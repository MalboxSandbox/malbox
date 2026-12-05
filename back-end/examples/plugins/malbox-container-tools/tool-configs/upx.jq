# Turns the upx-unpack JSON document (`upx-unpack <sample> <out>`: `upx -l`, `--fileinfo`, `-t`, `-d`) into a
# malbox report. malbox-container-tools fills in `plugin` and `schema_version`. No verdict: packing is common in
# legitimate software; tampered UPX headers are reported as a warning only.

def num: if . == null then "" else tostring end;
def size: if . == null then "" else "\(.) bytes" end;

{
  summary: (
    if .packed and .unpacked then "UPX-packed \(.format) (\(.method_name), \(.ratio_percent)% of \(.uncompressed_size) bytes), unpacked"
    elif .packed then "UPX-packed \(.format) (\(.method_name), \(.ratio_percent)%), unpacking failed"
    elif .tampered then "UPX markers but UPX cannot unpack: possibly tampered UPX headers"
    elif .not_packed then "not packed by UPX"
    else "not recognised by UPX: \((.messages | map(.message) | first) // "no result")"
    end),
  sections: [
    {
      id: "overview",
      title: "UPX packing",
      blocks: (
        [ {
            type: "kv",
            pairs: (
              [ {key: "Packed", value: (if .packed then "yes" elif .tampered then "unknown (UPX markers, not recognised)" else "no" end)},
                {key: "Format", value: .format},
                {key: "Architecture", value: .arch},
                {key: "Uncompressed size", value: (.uncompressed_size | size)},
                {key: "Compressed size", value: (.compressed_size | size)},
                {key: "Ratio", value: (if .ratio_percent == null then "" else "\(.ratio_percent)%" end)},
                {key: "UPX format version", value: (.upx_format_version | num)},
                {key: "Method", value: (if .method == null then "" else "\(.method_name) (\(.method))" end)},
                {key: "Level", value: (.level | num)},
                {key: "Filter", value: .filter, mono: true},
                {key: "Integrity test", value: (if .tested == null then "" elif .tested then "OK" else "failed" end)},
                {key: "Unpacked", value: (if .unpack_attempted then (if .unpacked then "yes" else "failed" end) else "" end)},
                {key: "Unpacked file", value: (.unpacked_name // ""), mono: true},
                {key: "Unpacked size", value: (.unpacked_size | size)},
                {key: "Unpacked SHA-256", value: (.unpacked_sha256 // ""), mono: true},
                {key: "UPX markers", value: (.markers | map(.marker) | join(", "))},
                {key: "File", value: .file_name, mono: true},
                {key: "Size", value: (.size | size)},
                {key: "SHA-256", value: .sha256, mono: true},
                {key: "UPX version", value: .version}
              ] | map(select(.value != "")))
          } ]
        + (if .packed and .unpacked then [{type: "callout", level: "info",
             text: "Packed with UPX (\(.format), \(.method_name)); the unpacked file \(.unpacked_name) was extracted for analysis."}]
           elif .packed then [{type: "callout", level: "warn",
             text: "UPX recognises the file but could not unpack it: possibly tampered UPX headers."}]
           else [] end)
        + (if .tampered then [{type: "callout", level: "warn",
             text: "The file carries UPX markers (\(.markers | map(.marker) | join(", "))) but UPX \(if .not_packed then "does not recognise it as packed" else "refuses to unpack it" end): its UPX headers were likely modified to defeat unpacking (\((.messages | map("\(.exception): \(.message)") | unique | join("; ")))). Unpack it manually or dynamically."}]
           else [] end)
        + (if .tested == false then [{type: "callout", level: "warn", text: "upx -t failed: the packed data is corrupt or was modified."}] else [] end)
        + [ .warnings[] | {type: "callout", level: "note", text: .} ]
      )
    },
    (if (.markers | length) > 0 then {
      id: "markers",
      title: "UPX markers",
      blocks: [{
        type: "table",
        columns: [
          {key: "marker", label: "Marker"},
          {key: "detail", label: "Detail"}
        ],
        rows: .markers,
        sortable: true,
        searchable: true
      }]
    } else empty end),
    (if (.messages | length) > 0 then {
      id: "messages",
      title: "UPX messages",
      blocks: [{
        type: "table",
        columns: [
          {key: "step", label: "Step"},
          {key: "exception", label: "Exception"},
          {key: "message", label: "Message"}
        ],
        rows: .messages,
        sortable: true,
        searchable: true
      }]
    } else empty end)
  ],
  raw: .
}
# The report topic of each section: what it is about.
| .sections |= map(.topic = {
    overview: "packing",
    markers: "packing",
    messages: "diagnostics"
  }[.id])
