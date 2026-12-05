# Turns the email-report JSON document (`email-report <message> <out>`, eml_parser + header analysis) into a malbox
# report. malbox-container-tools fills in `plugin` and `schema_version`.
#
# Verdict: none, except `suspicious` (medium confidence) when an authentication check failed (SPF, DKIM or DMARC
# did not pass) AND the message carries an executable or double-extension attachment: a spoofed sender delivering a
# program is the classic malspam pattern; either signal alone is too common in legitimate mail.

def plural($n; $word): "\($n) \($word)\(if $n == 1 then "" else "s" end)";
def addrs($list): [$list[] | if .name != "" then "\(.name) <\(.address)>" else .address end] | join(", ");
def host: (capture("^[A-Za-z][A-Za-z0-9+.-]*://(?:[^/@?#]*@)?(?<h>\\[[^\\]]*\\]|[^/:?#]+)") // capture("^(?<h>[^/:?#]+)")).h | ascii_downcase;
def ipkind: if test(":") then "network.ipv6" else "network.ipv4" end;
def auth_label: [.authentication.summary | to_entries[] | "\(.key)=\(.value | join("/"))"] | join(", ");

. as $d
| [.bodies[] | .index as $i | .urls[] | {url: ., part: $i}] as $urls
| ($urls | group_by(.url) | map({url: .[0].url, host: (.[0].url | host // ""), parts: (map(.part | tostring) | unique | join(", "))})) as $url_rows
| ([.bodies[] | .index as $i
    | (.emails[] | {type: "email", value: ., part: $i}),
      (.domains[] | {type: "domain", value: ., part: $i}),
      (.ips[] | {type: (if test(":") then "ipv6" else "ipv4" end), value: ., part: $i}),
      (.unc[] | {type: "unc path", value: ., part: $i})]
   | group_by([.type, .value])
   | map({type: .[0].type, value: .[0].value, parts: (map(.part | tostring) | unique | join(", "))})) as $body_iocs
| ([.heuristics[] | .id] ) as $hids
| ([$hids[] | select(. == "spf-fail" or . == "dkim-fail" or . == "dmarc-fail")] | length > 0) as $auth_fail
| ([$hids[] | select(. == "executable-attachment" or . == "double-extension")] | length > 0) as $exe
| {
  summary: (
    [ (if (.subject // "") != "" then "\"\(.subject)\"" else "no subject" end),
      "from \(if .from != "" then .from else "unknown" end)",
      plural(.received | length; "hop"),
      plural(.attachments | length; "attachment"),
      plural($url_rows | length; "URL"),
      plural(.heuristics | length; "heuristic")
    ] | join(", ")),
  verdict: (if $auth_fail and $exe then {
    classification: "suspicious",
    confidence: "medium",
    labels: ["auth-fail-with-executable-attachment"]
  } else null end),
  indicators: (
    [ (.addresses.from[] | {kind: "network.email", value: .address, context: "From"}),
      (.addresses.sender[] | {kind: "network.email", value: .address, context: "Sender"}),
      (.addresses["reply-to"][] | {kind: "network.email", value: .address, context: "Reply-To"}),
      (.addresses["return-path"][] | {kind: "network.email", value: .address, context: "Return-Path"}),
      (.addresses.to[] | {kind: "network.email", value: .address, context: "To"}),
      (.addresses.cc[] | {kind: "network.email", value: .address, context: "Cc"}),
      (.addresses.bcc[] | {kind: "network.email", value: .address, context: "Bcc"}),
      ($body_iocs[] | select(.type == "email") | {kind: "network.email", value: .value, context: "body part \(.parts)"}),
      ($url_rows[] | {kind: "network.url", value: .url, context: "body part \(.parts)"}),
      ($body_iocs[] | select(.type == "domain") | {kind: "network.domain", value: .value, context: "body part \(.parts)"}),
      (.received_domains[] | {kind: "network.domain", value: ., context: "Received"}),
      ($body_iocs[] | select(.type == "ipv4" or .type == "ipv6") | {kind: (.value | ipkind), value: .value, context: "body part \(.parts)"}),
      (.received_ips[] | {kind: ipkind, value: ., context: "Received"}),
      (if .x_originating_ip != "" then {kind: (.x_originating_ip | ipkind), value: .x_originating_ip, context: "X-Originating-IP"} else empty end),
      (.attachments[] | ({kind: "hash.sha256", value: .sha256, context: "attachment \(.filename)"},
                         (if .filename != "" then {kind: "file.name", value: .filename, context: "attachment"} else empty end)))
    ] | map(select(.value != "")) | unique_by([.kind, .value])),
  sections: [
    {
      id: "overview",
      title: "Email message",
      blocks: (
        [ {
            type: "kv",
            pairs: (
              [ {key: "Subject", value: (.subject // "")},
                {key: "From", value: addrs(.addresses.from)},
                {key: "Sender", value: addrs(.addresses.sender)},
                {key: "Reply-To", value: addrs(.addresses["reply-to"])},
                {key: "Return-Path", value: addrs(.addresses["return-path"])},
                {key: "To", value: addrs(.addresses.to)},
                {key: "Cc", value: addrs(.addresses.cc)},
                {key: "Bcc", value: addrs(.addresses.bcc)},
                {key: "Delivered-To", value: addrs(.addresses["delivered-to"])},
                {key: "Date", value: (.date // "")},
                {key: "Message-ID", value: .message_id, mono: true},
                {key: "In-Reply-To", value: .in_reply_to, mono: true},
                {key: "X-Mailer", value: .x_mailer},
                {key: "User-Agent", value: .user_agent},
                {key: "X-Originating-IP", value: .x_originating_ip, mono: true},
                {key: "Authentication", value: auth_label},
                {key: "Header fields", value: (.headers | length | tostring)},
                {key: "Received hops", value: (.received | length | tostring)},
                {key: "Text parts", value: (.bodies | length | tostring)},
                {key: "Attachments", value: (.attachments | length | tostring)},
                {key: "Size", value: "\(.size) bytes"},
                {key: "SHA-256", value: .sha256, mono: true},
                {key: "Parser", value: "eml_parser \(.version)"}
              ] | map(select(.value != "")))
          } ]
        # Callouts are findings the UI lists as signals (warn = suspicious,
        # info = notable). No single email heuristic makes a message
        # malicious: wrapper "error" heuristics are suspicious, "warn" ones
        # notable, "info" ones stay in the heuristics table. Parser
        # problems are notes.
        + [ .heuristics[] | select(.severity != "info")
            | {type: "callout", level: (if .severity == "error" then "warn" else "info" end), text: .description} ]
        + [ .warnings[] | {type: "callout", level: "note", text: .} ]
      )
    },
    (if (.heuristics | length) > 0 then {
      id: "heuristics",
      title: "Heuristics",
      blocks: [{
        type: "table",
        columns: [
          {key: "severity", label: "Severity"},
          {key: "id", label: "Heuristic"},
          {key: "description", label: "Description"}
        ],
        rows: .heuristics,
        sortable: true,
        searchable: true
      }]
    } else empty end),
    {
      id: "headers",
      title: "Headers",
      blocks: [{
        type: "table",
        columns: [
          {key: "index", label: "#", type: "number"},
          {key: "name", label: "Field"},
          {key: "value", label: "Value"}
        ],
        rows: .headers,
        sortable: true,
        searchable: true
      }]
    },
    (if ([.addresses[]] | add | length) > 0 then {
      id: "addresses",
      title: "Addresses",
      blocks: [{
        type: "table",
        columns: [
          {key: "field", label: "Field"},
          {key: "name", label: "Display name"},
          {key: "address", label: "Address"}
        ],
        rows: [.addresses | to_entries[] | .key as $f | .value[] | {field: $f, name, address}],
        sortable: true,
        searchable: true
      }]
    } else empty end),
    (if (.received | length) > 0 then {
      id: "received",
      title: "Received hops",
      blocks: [
        {type: "markdown", text: "Hop 1 is the origin, the last hop the final recipient server. Delay is the time since the previous dated hop."},
        {
          type: "table",
          columns: [
            {key: "hop", label: "Hop", type: "number"},
            {key: "from", label: "From"},
            {key: "ip", label: "From IP"},
            {key: "by", label: "By"},
            {key: "with", label: "With"},
            {key: "for", label: "For"},
            {key: "date", label: "Date", type: "datetime"},
            {key: "delay", label: "Delay (s)", type: "number"},
            {key: "warning", label: "Warnings"},
            {key: "line", label: "Received line"}
          ],
          rows: [.received[] | {
            hop,
            from: (.from | join(", ")),
            ip: (.from_ip | join(", ")),
            by: (.by | join(", ")),
            with,
            for: (.for | join(", ")),
            date: (.date // ""),
            delay: .delay_seconds,
            warning: (.warning | map(tostring) | join("; ")),
            line: .src
          }],
          sortable: true,
          searchable: true
        }
      ]
    } else empty end),
    (if (.authentication.results | length) > 0 or (.authentication.dkim_signatures | length) > 0
        or (.authentication.summary | length) > 0 then {
      id: "authentication",
      title: "Authentication",
      blocks: (
        [ {type: "kv", pairs: (
            [.authentication.summary | to_entries[] | {key: (.key | ascii_upcase), value: (.value | join(", "))}]
            + (if .authentication.arc_seals > 0 then [{key: "ARC seals", value: (.authentication.arc_seals | tostring)}] else [] end))} ]
        + (if (.authentication.results | length) > 0 then [{
            type: "table",
            columns: [
              {key: "source", label: "Source"},
              {key: "authserv_id", label: "Verifier"},
              {key: "method", label: "Method"},
              {key: "result", label: "Result"},
              {key: "domain", label: "Domain"},
              {key: "details", label: "Details"}
            ],
            rows: [.authentication.results[] | {
              source, authserv_id, method, result, domain,
              details: ([.properties | to_entries[] | "\(.key)=\(.value)"] + (if (.comment // "") != "" then ["(\(.comment))"] else [] end) | join(" "))
            }],
            sortable: true,
            searchable: true
          }] else [] end)
        + (if (.authentication.dkim_signatures | length) > 0 then [
            {type: "heading", level: 3, text: "DKIM signatures"},
            {
              type: "table",
              columns: [
                {key: "d", label: "Domain (d=)"},
                {key: "s", label: "Selector (s=)"},
                {key: "a", label: "Algorithm"},
                {key: "c", label: "Canonicalization"},
                {key: "i", label: "Identity (i=)"},
                {key: "headers", label: "Signed headers"},
                {key: "body_hash", label: "Body hash"}
              ],
              rows: [.authentication.dkim_signatures[] | {d: (.d // ""), s: (.s // ""), a: (.a // ""), c: (.c // ""), i: (.i // ""), headers, body_hash}],
              sortable: true,
              searchable: true
            }] else [] end)
      )
    } else empty end),
    (if (.bodies | length) > 0 then {
      id: "bodies",
      title: "Text parts",
      blocks: [
        .bodies[] |
        {type: "heading", level: 3, text: "Part \(.index): \(if .content_type != "" then .content_type else "untyped" end)"},
        {type: "kv", pairs: ([
          {key: "Charset", value: .charset},
          {key: "Transfer encoding", value: .transfer_encoding},
          {key: "Disposition", value: .disposition},
          {key: "Size", value: "\(.size) bytes, \(.chars) characters"},
          {key: "SHA-256", value: .sha256, mono: true},
          {key: "Indicators", value: "\(.urls | length) URLs, \(.emails | length) addresses, \(.domains | length) domains, \(.ips | length) IPs"}
        ] | map(select(.value != "")))},
        (if .truncated then {type: "callout", level: "note", text: "Preview shows the first \(.content | length) of \(.chars) characters."} else empty end),
        (if .content != "" then {type: "code", language: (if (.content_type | test("html")) then "html" else "text" end), text: .content} else empty end)
      ]
    } else empty end),
    (if ($url_rows | length) > 0 then {
      id: "urls",
      title: "URLs",
      blocks: [{
        type: "table",
        columns: [
          {key: "url", label: "URL"},
          {key: "host", label: "Host"},
          {key: "parts", label: "Parts"}
        ],
        rows: $url_rows,
        sortable: true,
        searchable: true
      }]
    } else empty end),
    (if ($body_iocs | length) > 0 then {
      id: "body-indicators",
      title: "Body indicators",
      blocks: [{
        type: "table",
        columns: [
          {key: "type", label: "Type"},
          {key: "value", label: "Value"},
          {key: "parts", label: "Parts"}
        ],
        rows: $body_iocs,
        sortable: true,
        searchable: true
      }]
    } else empty end),
    (if (.attachments | length) > 0 then {
      id: "attachments",
      title: "Attachments",
      blocks: [{
        type: "table",
        columns: [
          {key: "index", label: "#", type: "number"},
          {key: "filename", label: "File name"},
          {key: "saved_as", label: "Extracted as"},
          {key: "size", label: "Size", type: "number"},
          {key: "mime", label: "MIME type"},
          {key: "magic", label: "File type"},
          {key: "extension", label: "Extension"},
          {key: "flags", label: "Flags"},
          {key: "content_type", label: "Content-Type"},
          {key: "content_disposition", label: "Content-Disposition"},
          {key: "md5", label: "MD5", type: "mono"},
          {key: "sha1", label: "SHA-1", type: "mono"},
          {key: "sha256", label: "SHA-256", type: "mono"}
        ],
        rows: [.attachments[] | {
          index, filename, saved_as: (.saved_as // "not extracted"), size,
          mime: .mime_type_short, magic: .mime_type, extension,
          flags: ([ (if .executable then "executable" else empty end),
                    (if .double_extension then "double extension" else empty end),
                    (if .archive then "archive" else empty end) ] + .anomalies | unique | join(", ")),
          content_type, content_disposition, md5, sha1, sha256
        }],
        sortable: true,
        searchable: true
      }]
    } else empty end)
  ],
  raw: (del(.headers, .bodies, .received, .authentication, .heuristics, .addresses)
        | .attachments |= map(del(.sha512)))
}
| if .verdict == null then del(.verdict) else . end
# The report topic of each section: what it is about.
| .sections |= map(.topic = {
    overview: "summary",
    heuristics: "detections",
    headers: "structure",
    addresses: "metadata",
    received: "network",
    authentication: "signatures",
    bodies: "structure",
    urls: "network",
    "body-indicators": "detections",
    attachments: "embedded"
  }[.id])
