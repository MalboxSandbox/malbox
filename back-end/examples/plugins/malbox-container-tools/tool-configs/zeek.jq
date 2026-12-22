# Turns the Zeek log summary (`zeek-report.py <pcap> <out>` output, see
# images/zeek/zeek-report.py) into a malbox report.
# malbox-container-tools fills in `plugin` and `schema_version`.
#
# No verdict: Zeek describes traffic, it does not judge it.
# Indicators: DNS query names, HTTP hosts and URLs and TLS server names.

def text: if . == null then "" elif type == "string" then . else tojson end;
def url: "http://\(.host)\(.uri // "")";

[.http[] | select(.host != null and .host != "")] as $http
| [.ssl[] | select(.server_name != null and .server_name != "")] as $sni
| {
  summary: (
    "\(.conn_total) connections, \(.dns | length) DNS names, \(.http | length) HTTP requests, "
    + "\(.ssl | length) TLS sessions, \(.files | length) files"
    + (if (.errors | length) > 0 then ", \(.errors | length) errors" else "" end)
  ),
  indicators: (
    [
      (.dns[] | select(.query != null and .query != "") | {
        kind: "network.domain", value: .query, context: "DNS \(.qtype_name | text) query"
      }),
      ($http[] | {kind: "network.domain", value: .host, context: "HTTP host"}),
      ($http[] | {kind: "network.url", value: url, context: "HTTP \(.method | text)"}),
      ($sni[] | {kind: "network.domain", value: .server_name, context: "TLS server name"})
    ] | unique_by([.kind, .value])
  ),
  sections: [
    {
      id: "zeek-overview",
      title: "Zeek network logs",
      blocks: [
        {
          type: "kv",
          pairs: [
            {key: "Connections", value: "\(.conn_total)"},
            {key: "DNS names", value: "\(.dns | length)"},
            {key: "HTTP requests", value: "\(.http | length)"},
            {key: "TLS sessions", value: "\(.ssl | length)"},
            {key: "Files", value: "\(.files | length)"},
            (if .zeek_version != null then {key: "Zeek", value: .zeek_version} else empty end)
          ]
        },
        (if .conn_total > (.conn | length) then {
          type: "callout", level: "note",
          text: "\(.conn_total) connections; only the \(.conn | length) largest by bytes are listed."
        } else empty end)
      ]
    },
    (if (.conn | length) > 0 then {
      id: "zeek-conn",
      title: "Connections (Zeek)",
      blocks: [{
        type: "table",
        columns: [
          {key: "orig", label: "Source", type: "mono"},
          {key: "resp", label: "Destination", type: "mono"},
          {key: "port", label: "Port", type: "number"},
          {key: "proto", label: "Protocol"},
          {key: "service", label: "Service"},
          {key: "duration", label: "Duration (s)", type: "number"},
          {key: "orig_bytes", label: "Bytes sent", type: "number"},
          {key: "resp_bytes", label: "Bytes received", type: "number"}
        ],
        rows: [.conn[] | {
          orig: .["id.orig_h"], resp: .["id.resp_h"], port: .["id.resp_p"],
          proto, service: (.service | text), duration, orig_bytes, resp_bytes
        }],
        sortable: true,
        searchable: true
      }]
    } else empty end),
    (if (.dns | length) > 0 then {
      id: "zeek-dns",
      title: "DNS queries (Zeek)",
      blocks: [{
        type: "table",
        columns: [
          {key: "query", label: "Name", type: "mono"},
          {key: "qtype", label: "Type"},
          {key: "rcode", label: "Response code"},
          {key: "answers", label: "Answers", type: "mono"}
        ],
        rows: [.dns[] | {
          query, qtype: .qtype_name, rcode: (.rcode_name | text),
          answers: (.answers | map(text) | join(", "))
        }],
        sortable: true,
        searchable: true
      }]
    } else empty end),
    (if (.http | length) > 0 then {
      id: "zeek-http",
      title: "HTTP requests (Zeek)",
      blocks: [{
        type: "table",
        columns: [
          {key: "method", label: "Method"},
          {key: "url", label: "URL", type: "mono"},
          {key: "status", label: "Status", type: "number"},
          {key: "user_agent", label: "User agent"}
        ],
        rows: [.http[] | {
          method,
          url: (if .host != null and .host != "" then url else .uri end),
          status: .status_code, user_agent
        }],
        sortable: true,
        searchable: true
      }]
    } else empty end),
    (if (.ssl | length) > 0 then {
      id: "zeek-ssl",
      title: "TLS sessions (Zeek)",
      blocks: [{
        type: "table",
        columns: [
          {key: "server_name", label: "Server name", type: "mono"},
          {key: "version", label: "Version"},
          {key: "validation_status", label: "Certificate validation"}
        ],
        rows: [.ssl[] | {server_name, version, validation_status}],
        sortable: true,
        searchable: true
      }]
    } else empty end),
    (if (.files | length) > 0 then {
      id: "zeek-files",
      title: "Transferred files (Zeek)",
      blocks: [{
        type: "table",
        columns: [
          {key: "filename", label: "File name"},
          {key: "mime_type", label: "MIME type"},
          {key: "total_bytes", label: "Size", type: "number"},
          {key: "sha256", label: "SHA-256", type: "mono"}
        ],
        rows: [.files[] | {filename: (.filename | text), mime_type, total_bytes, sha256}],
        sortable: true,
        searchable: true
      }]
    } else empty end),
    (if (.errors | length) > 0 then {
      id: "zeek-errors",
      title: "Zeek errors",
      blocks: [
        {type: "callout", level: "note", text: "Zeek did not finish cleanly; results may be incomplete."},
        {type: "code", language: "text", text: (.errors | join("\n\n"))}
      ]
    } else empty end)
  ],
  raw: {zeek_version, conn_total, dns_names: (.dns | length), http_requests: (.http | length),
        tls_sessions: (.ssl | length), files: (.files | length)}
}
# The report topic of each section: what it is about.
| .sections |= map(.topic = {
    "zeek-overview": "network",
    "zeek-conn": "network",
    "zeek-dns": "network",
    "zeek-http": "network",
    "zeek-ssl": "network",
    "zeek-files": "network",
    "zeek-errors": "diagnostics"
  }[.id])
