# Turns the Suricata summary (`suricata-report.py <pcap> <out>` output, see
# images/suricata/suricata-report.py) into a malbox report.
# malbox-container-tools fills in `plugin` and `schema_version`.
#
# Verdict (ET Open severities: 1 = high, 2 = medium, 3 = low):
#   - any alert with severity 1 -> malicious,  score 80, confidence medium
#   - any alert with severity 2 -> suspicious, score 50, confidence medium
#   - otherwise                 -> no verdict
# Indicators: alert endpoint addresses (source and destination: an alert on a
# response packet has the remote server as its source; private, loopback,
# link-local and multicast addresses are excluded, they are the sandbox's own
# network), DNS query names and HTTP URLs.

def text: if . == null then "" elif type == "string" then . else tojson end;
def ipkind: if test(":") then "network.ipv6" else "network.ipv4" end;
def internal:
  test("^(10\\.|127\\.|0\\.|169\\.254\\.|192\\.168\\.|172\\.(1[6-9]|2[0-9]|3[01])\\.|22[4-9]\\.|2[3-5][0-9]\\.)")
  or test("^(::1?$|[fF][eE][89abAB][0-9a-fA-F]:|[fF][cdCD][0-9a-fA-F]{2}:|[fF][fF][0-9a-fA-F]{2}:)");
def url: "http://\(.hostname)\(.url // "")";

.alerts as $alerts
| [$alerts[].severity | select(. != null)] as $sev
| (if ($sev | length) > 0 then $sev | min else null end) as $top
| [.http[] | select(.hostname != null and .hostname != "")] as $http
| {
  summary: (
    (if .alert_count > 0
     then "\(.alert_count) Suricata \(if .alert_count == 1 then "alert" else "alerts" end)"
       + (if $top != null then " (highest severity \($top))" else "" end)
     else "No Suricata alerts" end)
    + ", \(.dns | length) DNS names, \(.http | length) HTTP requests, \(.tls | length) TLS sessions"
    + (if (.errors | length) > 0 then ", \(.errors | length) errors" else "" end)
  ),
  verdict: (
    if $top == 1 then {classification: "malicious", score: 80, confidence: "medium"}
    elif $top == 2 then {classification: "suspicious", score: 50, confidence: "medium"}
    else null end
  ),
  indicators: (
    [
      ($alerts[] | .signature as $sig | (.dest_ip, .src_ip)
        | select(. != null and (internal | not))
        | {kind: ipkind, value: ., context: "Suricata alert: \($sig | text)"}),
      (.dns[] | select(.rrname != null and .rrname != "") | {
        kind: "network.domain", value: .rrname, context: "DNS \(.rrtype | text) query"
      }),
      ($http[] | {kind: "network.url", value: url, context: "HTTP \(.http_method | text)"})
    ] | unique_by([.kind, .value])
  ),
  sections: [
    {
      id: "suricata-overview",
      title: "Suricata network IDS",
      blocks: [
        {
          type: "kv",
          pairs: [
            {key: "Alerts", value: "\(.alert_count)"},
            (if $top != null then {key: "Highest severity", value: "\($top)"} else empty end),
            {key: "Rule set", value: "ET Open"},
            {key: "Rules date", value: (.rules_date | text)},
            (if .suricata_version != null then {key: "Suricata", value: .suricata_version} else empty end),
            {key: "DNS names", value: "\(.dns | length)"},
            {key: "HTTP requests", value: "\(.http | length)"},
            {key: "TLS sessions", value: "\(.tls | length)"}
          ]
        },
        # Callouts are signals: severity-1 alerts are errors beside the
        # malicious verdict, severity-2 alerts warnings.
        ([$alerts[] | select(.severity == 1 or .severity == 2)] | unique_by(.signature_id)[] | {
          type: "callout",
          level: (if .severity == 1 then "error" else "warn" end),
          text: "Suricata alert \(.signature_id): \(.signature | text)"
        }),
        (if .alert_count > ($alerts | length) then {
          type: "callout", level: "note",
          text: "\(.alert_count) alerts; only the first \($alerts | length) are listed."
        } else empty end)
      ]
    },
    (if ($alerts | length) > 0 then {
      id: "suricata-alerts",
      title: "Suricata alerts",
      blocks: [{
        type: "table",
        columns: [
          {key: "ts", label: "Time", type: "datetime"},
          {key: "severity", label: "Severity", type: "number"},
          {key: "signature", label: "Signature"},
          {key: "signature_id", label: "SID", type: "number"},
          {key: "category", label: "Category"},
          {key: "src", label: "Source", type: "mono"},
          {key: "dest", label: "Destination", type: "mono"},
          {key: "proto", label: "Protocol"},
          {key: "app_proto", label: "App protocol"}
        ],
        rows: [$alerts[] | {
          ts, severity, signature, signature_id, category,
          src: ((.src_ip | text) + ":" + (.src_port | text)),
          dest: ((.dest_ip | text) + ":" + (.dest_port | text)),
          proto, app_proto
        }],
        sortable: true,
        searchable: true
      }]
    } else empty end),
    (if (.dns | length) > 0 then {
      id: "suricata-dns",
      title: "DNS queries (Suricata)",
      blocks: [{
        type: "table",
        columns: [
          {key: "rrname", label: "Name", type: "mono"},
          {key: "rrtype", label: "Type"},
          {key: "answers", label: "Answers", type: "mono"}
        ],
        rows: [.dns[] | {rrname, rrtype, answers: (.answers | map(text) | join(", "))}],
        sortable: true,
        searchable: true
      }]
    } else empty end),
    (if (.http | length) > 0 then {
      id: "suricata-http",
      title: "HTTP requests (Suricata)",
      blocks: [{
        type: "table",
        columns: [
          {key: "method", label: "Method"},
          {key: "url", label: "URL", type: "mono"},
          {key: "status", label: "Status", type: "number"},
          {key: "user_agent", label: "User agent"}
        ],
        rows: [.http[] | {
          method: .http_method,
          url: (if .hostname != null and .hostname != "" then url else .url end),
          status, user_agent: .http_user_agent
        }],
        sortable: true,
        searchable: true
      }]
    } else empty end),
    (if (.tls | length) > 0 then {
      id: "suricata-tls",
      title: "TLS sessions (Suricata)",
      blocks: [{
        type: "table",
        columns: [
          {key: "sni", label: "SNI", type: "mono"},
          {key: "version", label: "Version"},
          {key: "ja3", label: "JA3", type: "mono"}
        ],
        rows: [.tls[] | {sni, version, ja3}],
        sortable: true,
        searchable: true
      }]
    } else empty end),
    (if (.errors | length) > 0 then {
      id: "suricata-errors",
      title: "Suricata errors",
      blocks: [
        {type: "callout", level: "note", text: "Suricata did not finish cleanly; results may be incomplete."},
        {type: "code", language: "text", text: (.errors | join("\n\n"))}
      ]
    } else empty end)
  ],
  raw: {
    suricata_version, rules_date, alert_count,
    dns_names: (.dns | length), http_requests: (.http | length), tls_sessions: (.tls | length)
  }
}
| if .verdict == null then del(.verdict) else . end
# The report topic of each section: what it is about.
| .sections |= map(.topic = {
    "suricata-overview": "detections",
    "suricata-alerts": "detections",
    "suricata-dns": "network",
    "suricata-http": "network",
    "suricata-tls": "network",
    "suricata-errors": "diagnostics"
  }[.id])
