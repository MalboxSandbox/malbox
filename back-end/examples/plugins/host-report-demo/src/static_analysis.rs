//! Static analysis topics: what the file is, before it runs.

use base64::Engine;
use malbox::prelude::*;
use serde_json::json;

use crate::blocks::{Find, col, kv, kv_mono, num, table};
use crate::files;
use crate::findings::{C2_DOMAIN, C2_IP, MUTEX, PAYLOAD_URL, RUN_KEY};

pub(crate) fn file(s: SectionBuilder) -> SectionBuilder {
    let header = files::invoice_pe_header();
    let shown = &header[..header.len().min(256)];
    let encoded = base64::engine::general_purpose::STANDARD.encode(shown);

    s.callout(CalloutLevel::Info, "Packed with UPX")
        .kv([
            kv("Type", "PE32 executable (GUI), Intel 80386"),
            kv("Compiler", "Microsoft Visual C++ 2022"),
            kv("Packer", "UPX 3.96"),
            kv("Compiled", "2026-10-14 08:12 UTC"),
            kv_mono("Entry point", "0x0041A2F0"),
            kv("Subsystem", "Windows GUI"),
            kv_mono("Imphash", "9f8c3a1b0e7d42c6a5b19e03d7f4c2a8"),
            kv("Signature", "Not signed"),
            kv_mono(
                "PDB path",
                "C:\\Users\\builder\\source\\repos\\inv2611\\loader\\Release\\x86\\obj\\intermediate\\build-2026-10-14\\loader_stage1\\loader_stage1.pdb",
            ),
        ])
        .heading(3, "PE header")
        .markdown(
            "First 256 bytes of the file: the DOS header, the `PE` signature at `0x40`, the COFF \
             header (5 sections, compiled 2026-10-14) and the start of the optional header.",
        )
        .hex(encoded, 0)
}

const YARA_RULES: [(&str, &str); 4] = [
    (
        "Ransom_Generic_Encryptor",
        r#"rule Ransom_Generic_Encryptor {
    meta:
        description = "File-encryption routine used by ransomware loaders"
        severity = "critical"
    strings:
        $aes_sbox = { 63 7C 77 7B F2 6B 6F C5 30 01 67 2B FE D7 AB 76 }
        $ext      = ".locked" wide
        $note     = "README_RESTORE.txt" ascii wide
    condition:
        uint16(0) == 0x5A4D and $aes_sbox and 1 of ($ext, $note)
}"#,
    ),
    (
        "Suspicious_PowerShell_Download",
        r#"rule Suspicious_PowerShell_Download {
    strings:
        $a = "-ep bypass" ascii nocase
        $b = "DownloadFile" ascii nocase
    condition:
        all of them
}"#,
    ),
    (
        "Win_Persistence_RunKey",
        r#"rule Win_Persistence_RunKey {
    strings:
        $run = "CurrentVersion\\Run" wide
    condition:
        uint16(0) == 0x5A4D and $run
}"#,
    ),
    (
        "Packer_UPX",
        r#"rule Packer_UPX {
    strings:
        $s1 = "UPX0"
        $s2 = "UPX1"
    condition:
        uint16(0) == 0x5A4D and all of them
}"#,
    ),
];

pub(crate) fn signatures(s: SectionBuilder) -> SectionBuilder {
    let mut s = s
        .callout(CalloutLevel::Error, "Matches a ransomware encryption rule")
        .markdown(
            "4 rules from the `community-2026.11` ruleset matched the sample and the files it \
             dropped or unpacked.",
        )
        .block(table(
            vec![
                col("rule", "Rule"),
                col("file", "Matched in"),
                col("tag", "Tags"),
            ],
            vec![
                vec![
                    json!("Ransom_Generic_Encryptor"),
                    json!(files::PAYLOAD_DLL),
                    json!("ransomware"),
                ],
                vec![json!("Packer_UPX"), json!(files::SAMPLE), json!("packer")],
                vec![
                    json!("Suspicious_PowerShell_Download"),
                    json!(files::DROPPED_PS1),
                    json!("downloader"),
                ],
                vec![
                    json!("Win_Persistence_RunKey"),
                    json!(files::DROPPED_EXE),
                    json!("persistence"),
                ],
            ],
            Find::Sort,
        ));
    for (name, source) in YARA_RULES {
        s = s.heading(3, name).code("yara", source);
    }
    s
}

pub(crate) fn structure(s: SectionBuilder) -> SectionBuilder {
    s.callout(CalloutLevel::Info, "High-entropy code section")
        .block(table(
            vec![
                col("name", "Name"),
                num("virtual", "Virtual size"),
                num("raw", "Raw size"),
                num("entropy", "Entropy"),
            ],
            files::SECTIONS
                .iter()
                .map(|sec| {
                    vec![
                        json!(sec.name),
                        json!(sec.virtual_size),
                        json!(sec.raw_size),
                        json!(sec.entropy),
                    ]
                })
                .collect(),
            Find::Fixed,
        ))
        .markdown(
            "An entropy of **7.82** in `.text` is close to the 8.0 maximum: the code is packed or \
             encrypted and only readable once it runs.",
        )
}

pub(crate) fn imports(s: SectionBuilder) -> SectionBuilder {
    const FUNCTIONS: [(&str, &str, &str); 15] = [
        (
            "VirtualAllocEx",
            "kernel32.dll",
            "Allocates memory in another process",
        ),
        (
            "WriteProcessMemory",
            "kernel32.dll",
            "Writes code into another process",
        ),
        (
            "CreateRemoteThread",
            "kernel32.dll",
            "Runs code in another process",
        ),
        ("CreateFileW", "kernel32.dll", ""),
        ("GetModuleHandleA", "kernel32.dll", ""),
        ("Sleep", "kernel32.dll", ""),
        (
            "RegSetValueExW",
            "advapi32.dll",
            "Writes registry values, used for persistence",
        ),
        ("RegOpenKeyExW", "advapi32.dll", ""),
        ("OpenProcessToken", "advapi32.dll", ""),
        ("InternetOpenUrlA", "wininet.dll", "Downloads from a URL"),
        ("InternetReadFile", "wininet.dll", ""),
        ("HttpQueryInfoA", "wininet.dll", ""),
        ("MessageBoxW", "user32.dll", ""),
        ("GetForegroundWindow", "user32.dll", ""),
        ("ShowWindow", "user32.dll", ""),
    ];

    s.markdown("87 functions from 4 libraries. 5 of them are flagged.")
        .kv([
            kv("kernel32.dll", "48 functions"),
            kv("advapi32.dll", "12 functions"),
            kv("wininet.dll", "6 functions"),
            kv("user32.dll", "21 functions"),
        ])
        .block(table(
            vec![
                col("function", "Function"),
                col("library", "Library"),
                col("why", "Why it matters"),
            ],
            FUNCTIONS
                .iter()
                .map(|(f, lib, why)| vec![json!(f), json!(lib), json!(why)])
                .collect(),
            Find::SortSearch,
        ))
        .heading(3, "Exports")
        .block(table(
            vec![col("name", "Name"), num("ordinal", "Ordinal")],
            vec![],
            Find::Fixed,
        ))
}

pub(crate) fn strings(s: SectionBuilder) -> SectionBuilder {
    let rows = [
        (C2_DOMAIN, "Network", "0x0001A2C0"),
        (PAYLOAD_URL, "Network", "0x0001A300"),
        (RUN_KEY, "Persistence", "0x0001B140"),
        (MUTEX, "Mutex", "0x0001B1A0"),
        ("%APPDATA%\\svchost.exe", "File system", "0x0001B200"),
        ("README_RESTORE.txt", "Ransom note", "0x0001C010"),
    ];
    s.markdown(
        "Strings recovered after unpacking the UPX layer, filtered to the ones with analytical \
         value.",
    )
    .block(table(
        vec![
            col("string", "String"),
            col("category", "Category"),
            col("offset", "Offset"),
        ],
        rows.iter()
            .map(|(v, cat, off)| vec![json!(v), json!(cat), json!(off)])
            .collect(),
        Find::SortSearch,
    ))
}

pub(crate) fn config(s: SectionBuilder) -> SectionBuilder {
    let config = json!({
        "version": "2.3.0",
        "campaign": "inv-2611",
        "c2": {
            "hosts": [C2_DOMAIN],
            "fallback_ips": [C2_IP],
            "path": "/api/v2/ping",
            "protocol": "https",
            "port": 443,
            "beacon_interval_s": 60,
            "jitter_pct": 10
        },
        "stage2": {
            "url": PAYLOAD_URL,
            "save_as": "%TEMP%\\st2.bin",
            "loader": "%TEMP%\\update.ps1"
        },
        "persistence": {
            "method": "registry_run",
            "key": RUN_KEY,
            "value": "Updater",
            "copy_to": "%APPDATA%\\svchost.exe"
        },
        "mutex": MUTEX,
        "credentials": { "dump_lsass": true, "dump_to": "%TEMP%\\lsass_%PID%.dmp" },
        "ransom": {
            "extension": ".locked",
            "note": "README_RESTORE.txt",
            "cipher": "aes-256-cbc",
            "skip_dirs": ["Windows", "Program Files", "ProgramData"]
        },
        "evasion": { "check_vm": true, "check_debugger": true, "start_delay_ms": 2000 }
    });
    let resource = json!({
        "type": "RT_RCDATA",
        "name": 101,
        "language": 1033,
        "offset": "0x0002C400",
        "size": 1184,
        "encoding": "xor",
        "key": "0x5A"
    });

    s.markdown(format!(
        "Configuration decrypted from a resource of `{}`:",
        files::PAYLOAD_DLL
    ))
    .block(Block::Json {
        data: config,
        collapsed: false,
    })
    .markdown("The resource it was read from:")
    .json(resource)
}
