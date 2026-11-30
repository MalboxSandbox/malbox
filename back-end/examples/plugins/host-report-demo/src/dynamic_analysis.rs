//! Dynamic analysis topics: what the sample did during the detonation.

use malbox::prelude::*;
use serde_json::{Value, json};

use crate::blocks::{Find, col, kv, kv_mono, num, table};
use crate::files;
use crate::findings::{C2_DOMAIN, C2_IP, PAYLOAD_HOST, PAYLOAD_URL, RUN_KEY};

pub(crate) fn processes(s: SectionBuilder) -> SectionBuilder {
    s.callout(CalloutLevel::Error, "Reads and dumps LSASS memory")
        .callout(CalloutLevel::Warn, "Injects code into explorer.exe")
        .markdown("5 processes during the 60-second detonation window.")
        .tree([process_tree()])
        .heading(3, "svchost.exe")
        .kv([
            kv("PID", "4120"),
            kv("Parent", "invoice_2026_05.exe (3312)"),
            kv("Started", "+2.9s"),
            kv("Ended", "Still running"),
            kv_mono("Path", "C:\\Users\\admin\\AppData\\Roaming\\svchost.exe"),
            kv_mono(
                "Command line",
                "\"C:\\Users\\admin\\AppData\\Roaming\\svchost.exe\" -k netsvc",
            ),
            kv("Techniques", "T1547.001, T1003.001, T1055"),
        ])
}

fn node(label: &str, meta: Value, children: Vec<TreeNode>) -> TreeNode {
    TreeNode {
        label: label.into(),
        children,
        meta,
    }
}

fn process_tree() -> TreeNode {
    let conhost = node(
        "conhost.exe (PID 4396)",
        json!({
            "timestamp": "+8.7s",
            "ended": "+9.6s",
            "commandline": "\\??\\C:\\Windows\\system32\\conhost.exe 0xffffffff -ForceV1"
        }),
        vec![],
    );
    let powershell = node(
        "powershell.exe (PID 4388)",
        json!({
            "timestamp": "+8.7s",
            "ended": "+9.6s",
            "technique": "T1059.001",
            "severity": "suspicious",
            "commandline": "powershell.exe -nop -w hidden -ep bypass -f \"%TEMP%\\update.ps1\""
        }),
        vec![
            node(
                &format!("download -> {PAYLOAD_URL}"),
                json!({ "technique": "T1105", "timestamp": "+9.0s" }),
                vec![],
            ),
            conhost,
        ],
    );
    let explorer = node(
        "explorer.exe (PID 2264) [injected]",
        json!({
            "timestamp": "+6.1s",
            "ended": "Still running",
            "technique": "T1071.001",
            "severity": "suspicious",
            "path": "C:\\Windows\\explorer.exe"
        }),
        vec![node(
            &format!("C2 beacon -> {C2_IP}:443"),
            json!({ "technique": "T1071.001", "timestamp": "+64.3s", "interval": "60s" }),
            vec![],
        )],
    );
    let svchost = node(
        "svchost.exe (PID 4120) [dropped]",
        json!({
            "timestamp": "+2.9s",
            "ended": "Still running",
            "technique": "T1003.001",
            "severity": "malicious",
            "commandline": "\"C:\\Users\\admin\\AppData\\Roaming\\svchost.exe\" -k netsvc"
        }),
        vec![
            node(
                "persistence -> HKCU\\...\\Run\\Updater",
                json!({ "technique": "T1547.001", "timestamp": "+3.0s" }),
                vec![],
            ),
            node(
                "credential dump -> lsass.exe (PID 680)",
                json!({ "technique": "T1003.001", "timestamp": "+5.8s", "output": files::LSASS_DUMP }),
                vec![],
            ),
            explorer,
            powershell,
        ],
    );
    node(
        "invoice_2026_05.exe (PID 3312) [packed]",
        json!({
            "timestamp": "+0.0s",
            "ended": "+3.4s",
            "technique": "T1027.002",
            "severity": "malicious",
            "parent": "explorer.exe (1840)",
            "path": "C:\\Users\\admin\\Desktop\\invoice_2026_05.exe"
        }),
        vec![svchost],
    )
}

/// One notable event of the detonation.
struct Event {
    time: &'static str,
    process: &'static str,
    pid: u32,
    kind: &'static str,
    action: &'static str,
    target: &'static str,
    severity: &'static str,
    /// ATT&CK technique, empty when none applies.
    technique: &'static str,
}

#[expect(
    clippy::too_many_arguments,
    reason = "one argument per table column keeps EVENTS readable"
)]
const fn ev(
    time: &'static str,
    process: &'static str,
    pid: u32,
    kind: &'static str,
    action: &'static str,
    target: &'static str,
    severity: &'static str,
    technique: &'static str,
) -> Event {
    Event {
        time,
        process,
        pid,
        kind,
        action,
        target,
        severity,
        technique,
    }
}

const EVENTS: [Event; 12] = [
    ev(
        "+0.4s",
        "invoice_2026_05.exe",
        3312,
        "Process",
        "System information queried",
        "Computer name, locale, MachineGuid",
        "low",
        "T1082",
    ),
    ev(
        "+2.4s",
        "invoice_2026_05.exe",
        3312,
        "File",
        "File written",
        "%APPDATA%\\svchost.exe",
        "medium",
        "",
    ),
    ev(
        "+2.6s",
        "invoice_2026_05.exe",
        3312,
        "File",
        "File written",
        "%TEMP%\\update.ps1",
        "medium",
        "",
    ),
    ev(
        "+2.9s",
        "invoice_2026_05.exe",
        3312,
        "Process",
        "Process started",
        "svchost.exe (4120)",
        "medium",
        "",
    ),
    ev(
        "+3.0s",
        "svchost.exe",
        4120,
        "Registry",
        "Registry value set",
        "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater",
        "high",
        "T1547.001",
    ),
    ev(
        "+4.1s",
        "svchost.exe",
        4120,
        "Network",
        "DNS query",
        "cdn-telemetry-sync.example",
        "medium",
        "",
    ),
    ev(
        "+5.8s",
        "svchost.exe",
        4120,
        "Process",
        "Process memory read",
        "lsass.exe (680)",
        "high",
        "T1003.001",
    ),
    ev(
        "+6.0s",
        "svchost.exe",
        4120,
        "File",
        "File written",
        "%TEMP%\\lsass_680.dmp",
        "high",
        "T1003.001",
    ),
    ev(
        "+6.1s",
        "svchost.exe",
        4120,
        "Process",
        "Code injected",
        "explorer.exe (2264)",
        "high",
        "T1055",
    ),
    ev(
        "+8.7s",
        "svchost.exe",
        4120,
        "Process",
        "Process started",
        "powershell.exe (4388)",
        "medium",
        "T1059.001",
    ),
    ev(
        "+9.0s",
        "powershell.exe",
        4388,
        "Network",
        "HTTP request",
        "GET http://198.51.100.7/st2.bin",
        "high",
        "T1105",
    ),
    ev(
        "+64.3s",
        "explorer.exe",
        2264,
        "Network",
        "HTTPS beacon",
        "203.0.113.42:443",
        "high",
        "T1071.001",
    ),
];

pub(crate) fn events(s: SectionBuilder) -> SectionBuilder {
    let rows = EVENTS
        .iter()
        .map(|e| {
            vec![
                json!(e.time),
                json!(e.process),
                json!(e.kind),
                json!(e.action),
                json!(e.target),
            ]
        })
        .collect();
    let timeline = EVENTS.iter().map(|e| {
        let mut meta = json!({ "process": e.process, "pid": e.pid, "target": e.target });
        if !e.technique.is_empty() {
            meta["technique"] = json!(e.technique);
        }
        TimelineEvent {
            ts: e.time.into(),
            label: format!("{}: {}", e.action, e.target),
            severity: Some(e.severity.into()),
            meta,
        }
    });

    s.callout(CalloutLevel::Info, "Queries system information")
        .block(table(
            vec![
                col("time", "Time"),
                col("process", "Process"),
                col("type", "Type"),
                col("event", "Event"),
                col("target", "Target"),
            ],
            rows,
            Find::SortSearch,
        ))
        .heading(3, "Timeline")
        .timeline(timeline)
}

pub(crate) fn network(s: SectionBuilder) -> SectionBuilder {
    s.callout(CalloutLevel::Error, "Beacons to a newly registered domain")
        .callout(
            CalloutLevel::Warn,
            "Downloads a second stage with PowerShell",
        )
        .kv([
            kv("Hosts", "2"),
            kv("DNS requests", "1"),
            kv("HTTP requests", "1"),
            kv("Connections", "3"),
        ])
        .heading(3, "DNS")
        .block(table(
            vec![
                col("domain", "Domain"),
                col("type", "Type"),
                col("answer", "Answer"),
                col("note", "Note"),
            ],
            vec![vec![
                json!(C2_DOMAIN),
                json!("A"),
                json!(C2_IP),
                json!("Registered 3 days ago"),
            ]],
            Find::Fixed,
        ))
        .heading(3, "HTTP")
        .block(table(
            vec![
                col("method", "Method"),
                col("url", "URL"),
                num("status", "Status"),
                col("size", "Size"),
                col("process", "Process"),
            ],
            vec![vec![
                json!("GET"),
                json!(PAYLOAD_URL),
                json!(200),
                json!("184 KB"),
                json!("powershell.exe"),
            ]],
            Find::Fixed,
        ))
        .heading(3, "Connections")
        .block(table(
            vec![
                col("protocol", "Protocol"),
                col("destination", "Destination"),
                col("process", "Process"),
                num("sessions", "Sessions"),
                col("data", "Data"),
            ],
            vec![
                vec![
                    json!("TLS"),
                    json!(format!("{C2_IP}:443")),
                    json!("explorer.exe"),
                    json!(3),
                    json!("4.2 KB"),
                ],
                vec![
                    json!("HTTP"),
                    json!(format!("{PAYLOAD_HOST}:80")),
                    json!("powershell.exe"),
                    json!(1),
                    json!("186 KB"),
                ],
                vec![
                    json!("DNS"),
                    json!("10.0.2.3:53"),
                    json!("svchost.exe"),
                    json!(1),
                    json!("0.2 KB"),
                ],
            ],
            Find::Sort,
        ))
        .heading(3, "Communication graph")
        .graph(graph_nodes(), graph_edges())
        .download(files::PCAP, "Download network capture (PCAP)")
}

fn graph_nodes() -> Vec<GraphNode> {
    let n = |id: &str, label: &str, meta: Value| GraphNode {
        id: id.into(),
        label: label.into(),
        meta,
    };
    vec![
        n(
            "sample",
            files::SAMPLE,
            json!({ "type": "malware", "pid": 3312 }),
        ),
        n(
            "svchost",
            "svchost.exe (dropped)",
            json!({ "type": "malware", "pid": 4120 }),
        ),
        n(
            "explorer",
            "explorer.exe (injected)",
            json!({ "type": "injected_process", "pid": 2264 }),
        ),
        n(
            "powershell",
            "powershell.exe",
            json!({ "type": "process", "pid": 4388 }),
        ),
        n(
            "lsass",
            "lsass.exe",
            json!({ "type": "target_process", "pid": 680 }),
        ),
        n(
            "registry",
            "HKCU\\...\\Run\\Updater",
            json!({ "type": "persistence" }),
        ),
        n(
            "dns",
            "DNS resolver",
            json!({ "type": "infrastructure", "ip": "10.0.2.3" }),
        ),
        n(
            "c2_domain",
            C2_DOMAIN,
            json!({ "type": "c2_domain", "registered": "3 days before the run" }),
        ),
        n(
            "c2_ip",
            &format!("{C2_IP}:443"),
            json!({ "type": "c2_server", "port": 443 }),
        ),
        n(
            "payload",
            &format!("{PAYLOAD_HOST}:80"),
            json!({ "type": "c2_server", "port": 80 }),
        ),
    ]
}

fn graph_edges() -> Vec<GraphEdge> {
    let e = |from: &str, to: &str, label: &str| GraphEdge {
        from: from.into(),
        to: to.into(),
        label: Some(label.into()),
    };
    vec![
        e("sample", "svchost", "drops and starts"),
        e("svchost", "registry", "persistence (T1547.001)"),
        e("svchost", "lsass", "credential dump (T1003.001)"),
        e("svchost", "explorer", "code injection (T1055)"),
        e("svchost", "powershell", "starts"),
        e("svchost", "dns", "DNS query"),
        e("dns", "c2_domain", "resolves"),
        e("c2_domain", "c2_ip", "A record"),
        e("explorer", "c2_ip", "HTTPS beacon every 60s"),
        e("powershell", "payload", "GET /st2.bin"),
    ]
}

pub(crate) fn files(s: SectionBuilder) -> SectionBuilder {
    s.callout(CalloutLevel::Warn, "Drops and runs a copy of itself")
        .block(table(
            vec![
                col("path", "Path"),
                col("by", "Written by"),
                col("size", "Size"),
                col("result", "Result"),
            ],
            vec![
                vec![
                    json!("%APPDATA%\\svchost.exe"),
                    json!(files::SAMPLE),
                    json!("184 KB"),
                    json!("Malicious 88"),
                ],
                vec![
                    json!("%TEMP%\\update.ps1"),
                    json!(files::SAMPLE),
                    json!("3.1 KB"),
                    json!("Suspicious 54"),
                ],
                vec![
                    json!("%TEMP%\\lsass_680.dmp"),
                    json!("svchost.exe"),
                    json!("48.2 MB"),
                    json!("Memory dump"),
                ],
                vec![
                    json!("%USERPROFILE%\\Desktop\\readme.txt"),
                    json!(files::SAMPLE),
                    json!("412 B"),
                    json!("Not analysed"),
                ],
            ],
            Find::Sort,
        ))
        .heading(3, files::DROPPED_PS1)
        .markdown("Run hidden by `svchost.exe` at +8.7s to fetch the second stage:")
        .code("powershell", files::UPDATE_PS1)
        .heading(3, files::LSASS_DUMP)
        .markdown(
            "Memory of `lsass.exe` (PID 680), written by `svchost.exe`. Open it in a debugger \
             or with a minidump parser.",
        )
        .download(files::LSASS_DUMP, "Download memory dump")
}

pub(crate) fn registry(s: SectionBuilder) -> SectionBuilder {
    s.callout(CalloutLevel::Warn, "Starts itself at sign-in")
        .block(table(
            vec![
                col("op", "Operation"),
                col("key", "Key"),
                col("value", "Value"),
                col("data", "Data"),
                col("process", "Process"),
            ],
            vec![
                vec![
                    json!("Set"),
                    json!(RUN_KEY),
                    json!("Updater"),
                    json!("%APPDATA%\\svchost.exe"),
                    json!("svchost.exe"),
                ],
                vec![
                    json!("Read"),
                    json!("HKLM\\SOFTWARE\\Microsoft\\Cryptography"),
                    json!("MachineGuid"),
                    json!(""),
                    json!(files::SAMPLE),
                ],
            ],
            Find::Fixed,
        ))
}

pub(crate) fn screenshots(s: SectionBuilder) -> SectionBuilder {
    s.markdown("Captured during the 60-second detonation window.")
        .image(
            files::SHOT_T4,
            Some("T+4s · Fake invoice viewer opens".into()),
        )
        .image(
            files::SHOT_T12,
            Some("T+12s · Desktop after the drop".into()),
        )
        .image(files::SHOT_T60, Some("T+60s · No visible window".into()))
}
