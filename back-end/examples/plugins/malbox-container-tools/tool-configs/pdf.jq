# Turns pdf-report's JSON (`pdf-report <sample> <artifacts-dir>` output: pdfid
# keyword triage + pikepdf structural walk) into a malbox report.
# malbox-container-tools fills in `plugin` and `schema_version`.

def str: if . == null then "" else tostring end;
def yn: if . == true then "yes" elif . == false then "no" else "unknown" end;
# Callout level of a heuristic. Callouts are findings the UI lists as signals
# (warn = suspicious, info = notable); no single PDF heuristic is malicious on
# its own, and low-severity ones stay in the heuristics table.
def level: if . == "high" then "warn" else "info" end;
def table(cols; rows): {type: "table", columns: cols, rows: rows, sortable: true, searchable: true};
def kv(pairs): {type: "kv", pairs: [pairs[] | select(.value != null and .value != "")]};
def triggers: [(.triggers // [])[] | "\(.trigger) (\(.host))"] | join("; ");
def plural(n; word): "\(n) \(word)" + (if n == 1 then "" else "s" end);

. as $d
| ($d.file // {}) as $file
| ($d.pdfid // {}) as $pid
| ($d.structure // {}) as $st
| ($d.encryption // {}) as $enc
| ($d.javascript // []) as $js
| ($d.actions // []) as $actions
| ($d.embedded_files // []) as $emb
| ($d.uris // []) as $uris
| ($d.forms // {}) as $forms
| ($d.metadata // {}) as $meta
| ($meta.docinfo // {}) as $info
| ($d.heuristics // []) as $h
| ($d.warnings // []) as $warnings
| ($d.errors // []) as $errors
| [$js[] | select(.auto)] as $autojs
| [$actions[] | select(.type == "Launch")] as $launch
| [$emb[] | select(.executable)] as $exe
| [$h[] | select(.severity == "high")] as $high
# Verdict rule: suspicious when a script runs without user interaction
# (OpenAction, page/document additional actions, the JavaScript name tree,
# XFA initialize/ready events), a Launch action exists, or an embedded file
# is an executable. These are the classic PDF dropper/exploit carriers;
# nothing here proves maliciousness, so no "malicious" and no "clean".
| ([$h[] | select(.id == "javascript_auto" or .id == "launch" or .id == "embedded_executable") | .id]
   | unique) as $verdict_ids
| {
    summary: ([
      (if ($st | length) > 0 then "PDF \($st.pdf_version), \(plural($st.pages; "page"))"
       elif $enc.encrypted == true then "encrypted PDF (user password required)"
       else "PDF (structure not parsed)" end),
      (if ($js | length) > 0 then "\($js | length) JavaScript (\($autojs | length) automatic)" else empty end),
      (if ($actions | length) > 0
       then plural($actions | length; "action") + (if ($launch | length) > 0 then " incl. Launch" else "" end)
       else empty end),
      (if ($emb | length) > 0
       then plural($emb | length; "embedded file")
            + (if ($exe | length) > 0 then " (\($exe | length) executable)" else "" end)
       else empty end),
      (if ($uris | length) > 0 then plural($uris | length; "URI") else empty end),
      (if ($high | length) > 0 then plural($high | length; "high-severity finding") else empty end)
    ] | join(", ")),
    ttps: (if ($js | length) > 0 then [{
      id: "T1059.007",
      name: "Command and Scripting Interpreter: JavaScript",
      evidence: "\($js | length) embedded script(s); automatic: \($autojs | length)"
    }] else [] end),
    indicators: ([
      ($uris[] | {kind: "network.url", value: .uri, context: "\(.source) \(.object)"}),
      ($uris[] | select(.host != null and .host_type != null)
        | {kind: "network.\(.host_type)", value: .host, context: "host of \(.uri)"}),
      ($emb[] | select(.name != null) | {kind: "file.name", value: .name, context: "embedded file \(.object)"}),
      ($launch[] | select(.file != null) | {kind: "file.name", value: .file, context: "Launch action \(.object)"}),
      ($launch[] | select(.params != null)
        | {kind: "host.command_line", value: .target, context: "Launch action \(.object)"}),
      ($actions[] | select((.type == "GoToR" or .type == "GoToE" or .type == "ImportData")
                           and .file != null and .url == null)
        | select(.file | test("^[A-Za-z][A-Za-z0-9+.-]*://") | not)
        | {kind: "host.file_path", value: .file, context: "\(.type) action \(.object)"})
    ] | unique_by([.kind, .value])),
    sections: [
      {
        id: "overview",
        title: "PDF document",
        blocks: ([
          kv([
            {key: "Header", value: ($file.header // "none")},
            {key: "Header offset", value: ($file.header_offset | str)},
            {key: "PDF version", value: ($st.pdf_version | str)},
            {key: "Pages", value: ($st.pages | str)},
            {key: "Objects", value: ($st.objects | str)},
            {key: "Streams", value: ($st.streams | str)},
            {key: "Encrypted", value: ($enc.encrypted | yn)},
            {key: "Linearized", value: (if $st.linearized == null then null else $st.linearized | yn end)},
            {key: "%%EOF markers", value: ($pid.eof_count | str)},
            {key: "Bytes after last %%EOF", value: ($pid.bytes_after_last_eof | str)},
            {key: "Entropy (total)", value: (($pid.entropy // {}).total | str)},
            {key: "Entropy inside streams", value: (($pid.entropy // {}).inside_streams | str)},
            {key: "Entropy outside streams", value: (($pid.entropy // {}).outside_streams | str)},
            {key: "JavaScript", value: ($js | length | tostring)},
            {key: "Actions", value: ($actions | length | tostring)},
            {key: "Embedded files", value: ($emb | length | tostring)},
            {key: "URIs", value: ($uris | length | tostring)},
            {key: "Title", value: $info.Title},
            {key: "Author", value: $info.Author},
            {key: "Creator", value: $info.Creator},
            {key: "Producer", value: $info.Producer},
            {key: "Tools", value: "pdfid \(($d.tools // {}).pdfid | str) (PyPI \(($d.tools // {}).pdfid_package | str)), pikepdf \(($d.tools // {}).pikepdf | str), qpdf \(($d.tools // {}).qpdf | str)"}
          ]),
          ($errors[] | {type: "callout", level: "note", text: "Analysis error: \(.)"}),
          ($h[] | select(.severity != "low") | {type: "callout", level: (.severity | level), text: "\(.title): \(.detail)"}),
          (if ($h | length) > 0 then
             table([{key: "severity", label: "Severity"}, {key: "id", label: "Heuristic"},
                    {key: "title", label: "Finding"}, {key: "detail", label: "Detail"}]; $h)
           else empty end)
        ])
      },
      (if ($pid.keywords // [] | length) > 0 then {
        id: "keywords",
        title: "Keywords",
        blocks: ([
          table(
            [{key: "keyword", label: "Keyword"}, {key: "count", label: "Count", type: "number"},
             {key: "hexcode_count", label: "Hex-encoded", type: "number"}];
            [$pid.keywords[] | {keyword: .name, count, hexcode_count}]
          ),
          (if ($pid.names // [] | length) > 0 then
            {type: "heading", level: 3, text: "Hex-encoded names"},
            table(
              [{key: "name", label: "Name (decoded)"}, {key: "count", label: "Count", type: "number"},
               {key: "hexcode_count", label: "Hex-encoded", type: "number"}];
              [$pid.names[] | {name, count, hexcode_count}]
            )
          else empty end),
          kv([
            {key: "pdfid header", value: $pid.header},
            {key: "Distinct names", value: ($pid.names_total | str)},
            {key: "Bytes total", value: (($pid.entropy // {}).total_bytes | str)},
            {key: "Bytes inside streams", value: (($pid.entropy // {}).inside_streams_bytes | str)},
            {key: "Bytes outside streams", value: (($pid.entropy // {}).outside_streams_bytes | str)}
          ])
        ])
      } else empty end),
      (if ($st | length) > 0 or $enc.encrypted == true then {
        id: "structure",
        title: "Structure",
        blocks: ([
          (if ($st | length) > 0 then kv([
            {key: "PDF version", value: ($st.pdf_version | str)},
            {key: "Extension level", value: ($st.extension_level | str)},
            {key: "Pages", value: ($st.pages | str)},
            {key: "Objects", value: ($st.objects | str)},
            {key: "Streams", value: ($st.streams | str)},
            {key: "Object streams", value: ($st.object_streams | str)},
            {key: "Objects in object streams", value: ($st.objects_in_object_streams | str)},
            {key: "Cross-reference streams", value: ($st.xref_streams | str)},
            {key: "Xref entries", value: ($st.xref_entries // {} | to_entries | map("\(.key): \(.value)") | join(", "))},
            {key: "Images", value: ($st.images | str)},
            {key: "Fonts", value: ($st.fonts | str)},
            {key: "Outline items", value: ($st.outline_items | str)},
            {key: "Chained filters", value: ($st.filter_chains | str)},
            {key: "JBIG2 streams", value: ($st.jbig2_streams // [] | join(", "))},
            {key: "Linearized", value: ($st.linearized | yn)},
            {key: "Trailer keys", value: ($st.trailer_keys // [] | join(" ")), mono: true},
            {key: "Trailer /ID", value: ($st.has_id | yn)}
          ]) else empty end),
          (if $enc.encrypted == true then
            {type: "heading", level: 3, text: "Encryption"},
            kv([
              {key: "Security handler", value: $enc.filter},
              {key: "Revision (R)", value: ($enc.R | str)},
              {key: "Version (V)", value: ($enc.V | str)},
              {key: "Permissions (P)", value: ($enc.P | str)},
              {key: "Key length (bits)", value: ($enc.bits | str)},
              {key: "Stream method", value: $enc.stream_method},
              {key: "String method", value: $enc.string_method},
              {key: "Embedded file method", value: $enc.file_method},
              {key: "Empty user password", value: ($enc.user_password_empty | yn)},
              {key: "Empty owner password", value: (if $enc.owner_password_empty == null then null else $enc.owner_password_empty | yn end)},
              {key: "Permissions", value: ($enc.permissions // {} | to_entries | map("\(.key)=\(.value | yn)") | join(", "))},
              {key: "Source", value: (if $enc.source == "raw" then "raw /Encrypt dictionary (not decrypted)" else $enc.source end)}
            ])
          else empty end),
          (if ($st.filters // {} | length) > 0 then
            {type: "heading", level: 3, text: "Stream filters"},
            table([{key: "filter", label: "Filter"}, {key: "streams", label: "Streams", type: "number"}];
                  [$st.filters | to_entries[] | {filter: .key, streams: .value}])
          else empty end),
          (if ($st.annotations // {} | length) > 0 then
            {type: "heading", level: 3, text: "Annotations"},
            table([{key: "subtype", label: "Subtype"}, {key: "count", label: "Count", type: "number"}];
                  [$st.annotations | to_entries[] | {subtype: .key, count: .value}])
          else empty end),
          (if ($st.object_types // {} | length) > 0 then
            {type: "heading", level: 3, text: "Object types"},
            table([{key: "type", label: "/Type"}, {key: "count", label: "Objects", type: "number"}];
                  [$st.object_types | to_entries[] | {type: .key, count: .value}])
          else empty end)
        ])
      } else empty end),
      # Bytes outside the PDF proper (polyglots, appended payloads).
      (if $file.before_header_bytes or $file.after_eof_bytes then {
        id: "outside-data",
        title: "Data outside the PDF",
        blocks: [
          ($file.before_header_bytes // empty
           | {type: "heading", level: 3, text: "Before the %PDF header (\(.total_size) bytes, first \(.size) shown)"},
             {type: "hex", bytes_b64: .bytes_b64, offset: .offset}),
          ($file.after_eof_bytes // empty
           | {type: "heading", level: 3, text: "After the last %%EOF (\(.total_size) bytes, first \(.size) shown)"},
             {type: "hex", bytes_b64: .bytes_b64, offset: .offset})
        ]
      } else empty end),
      (if ($actions | length) > 0 then {
        id: "actions",
        title: "Actions",
        blocks: [table(
          [{key: "type", label: "Type"}, {key: "trigger", label: "Trigger"},
           {key: "auto", label: "Automatic", type: "bool"}, {key: "object", label: "Object"},
           {key: "target", label: "Target"}, {key: "details", label: "Details"}];
          [$actions[] | {
            type, trigger: triggers, auto, object, target: (.target | str),
            details: ([
              (.directory | select(. != null) | "directory: \(.)"),
              (.operation | select(. != null) | "operation: \(.)"),
              (.new_window | select(. != null) | "new window: \(. | yn)"),
              (.platforms // {} | to_entries[] | select(.key != "Win")
                | "\(.key): \(.value | to_entries | map("\(.key)=\(.value)") | join(" "))"),
              (.destination | select(. != null) | "destination: \(.)"),
              (.embedded_target | select(. != null) | "target: \(.)"),
              (.flags | select(. != null) | "flags: \(.)"),
              (.fields | select(. != null) | "fields: \(.)"),
              (.assets // [] | select(length > 0) | "assets: \(join(", "))")
            ] | join("; "))
          }]
        )]
      } else empty end),
      (if ($js | length) > 0 then {
        id: "javascript",
        title: "JavaScript",
        blocks: ([
          table(
            [{key: "id", label: "#", type: "number"}, {key: "trigger", label: "Trigger"},
             {key: "auto", label: "Automatic", type: "bool"}, {key: "object", label: "Object"},
             {key: "length", label: "Length", type: "number"}, {key: "urls", label: "URLs"},
             {key: "sha256", label: "SHA-256", type: "mono"}, {key: "artifact", label: "Artifact"}];
            [$js[] | {id, trigger: triggers, auto, object: (.object + (if .js_stream != null then " (stream \(.js_stream))" else "" end)),
                      length, urls: (.urls // [] | join(" ")), sha256, artifact: (.artifact | str)}]
          ),
          ($js[] | (
            {type: "heading", level: 3, text: "Script \(.id): \(triggers)"},
            (if .truncated then {type: "callout", level: "note",
              text: "Shown truncated; the full script (\(.length) characters) is in artifact \(.artifact | str)."}
             else empty end),
            {type: "code", language: "javascript", text: .code}
          ))
        ])
      } else empty end),
      (if ($uris | length) > 0 then {
        id: "uris",
        title: "URIs",
        blocks: [table(
          [{key: "uri", label: "URI"}, {key: "host", label: "Host"}, {key: "source", label: "Source"},
           {key: "object", label: "Object"}, {key: "trigger", label: "Trigger"}];
          [$uris[] | {uri, host: (.host | str), source, object, trigger: (.trigger | str)}]
        )]
      } else empty end),
      (if ($emb | length) > 0 then {
        id: "embedded-files",
        title: "Embedded files",
        blocks: [table(
          [{key: "name", label: "Name"}, {key: "size", label: "Size", type: "number"},
           {key: "mime", label: "MIME"}, {key: "magic", label: "Type"},
           {key: "executable", label: "Executable", type: "bool"}, {key: "declared", label: "Declared MIME / size"},
           {key: "sha256", label: "SHA-256", type: "mono"}, {key: "md5", label: "MD5", type: "mono"}, {key: "object", label: "Object"},
           {key: "where", label: "Referenced from"}, {key: "description", label: "Description"},
           {key: "artifact", label: "Artifact"}];
          [$emb[] | {
            name: (.name // "(unnamed)"), size, mime: (.mime | str), magic: (.magic | str),
            executable, declared: "\(.declared_mime | str) / \(.declared_size | str)",
            sha256, md5, object, where: triggers, description: (.description | str),
            artifact: (.artifact | str)
          }]
        )]
      } else empty end),
      (if $forms.acroform == true then {
        id: "forms",
        title: "Forms",
        blocks: ([
          kv([
            {key: "Fields", value: ($forms.fields // [] | length | tostring)},
            {key: "NeedAppearances", value: (if $forms.need_appearances == null then null else $forms.need_appearances | yn end)},
            {key: "SigFlags", value: ($forms.sig_flags | str)},
            {key: "XFA parts", value: ($forms.xfa // [] | length | tostring)},
            {key: "XFA size", value: ($forms.xfa_size | str)},
            {key: "XFA artifact", value: $forms.xfa_artifact, mono: true}
          ]),
          (if ($forms.fields // [] | length) > 0 then
            {type: "heading", level: 3, text: "Fields"},
            table(
              [{key: "name", label: "Name"}, {key: "type", label: "Type"}, {key: "value", label: "Value"},
               {key: "flags", label: "Flags", type: "number"}, {key: "actions", label: "Actions"},
               {key: "object", label: "Object"}];
              [$forms.fields[] | {name, type: (.type | str), value: (.value | str), flags,
                                  actions: (.actions // [] | join(" ")), object: (.object | str)}]
            )
          else empty end),
          (if ($forms.xfa // [] | length) > 0 then
            {type: "heading", level: 3, text: "XFA"},
            table(
              [{key: "part", label: "Packet"}, {key: "size", label: "Size", type: "number"},
               {key: "object", label: "Object"}, {key: "sha256", label: "SHA-256", type: "mono"}];
              [$forms.xfa[] | {part, size, object, sha256}]
            )
          else empty end),
          (if ($forms.xfa_scripts // [] | length) > 0 then
            table(
              [{key: "index", label: "XFA script", type: "number"}, {key: "activity", label: "Event"},
               {key: "language", label: "Language"}, {key: "length", label: "Length", type: "number"},
               {key: "javascript", label: "JavaScript #", type: "number"}];
              [$forms.xfa_scripts[] | {index, activity: (.activity | str), language, length,
                                       javascript: .javascript_id}]
            )
          else empty end)
        ])
      } else empty end),
      (if ($info | length) > 0 or ($meta.xmp // {} | length) > 0 or ($pid.dates // [] | length) > 0 then {
        id: "metadata",
        title: "Metadata",
        blocks: ([
          (if ($info | length) > 0 then
            {type: "heading", level: 3, text: "Document information"},
            kv([$info | to_entries[] | {key, value: (.value | str)}])
          else empty end),
          (if ($meta.xmp // {} | length) > 0 then
            {type: "heading", level: 3, text: "XMP (\($meta.xmp_size | str) bytes)"},
            kv([$meta.xmp | to_entries[] | {key, value: (.value | str)}])
          else empty end),
          (if ($pid.dates // [] | length) > 0 then
            {type: "heading", level: 3, text: "Dates found in the file"},
            table([{key: "name", label: "Key"}, {key: "value", label: "Date"}];
                  [$pid.dates[] | {name, value}])
          else empty end)
        ])
      } else empty end),
      (if ($warnings | length) + ($errors | length) > 0 then {
        id: "warnings",
        title: "Warnings",
        blocks: [table(
          [{key: "level", label: "Level"}, {key: "message", label: "Message"}];
          [($errors[] | {level: "error", message: .}), ($warnings[] | {level: "warning", message: .})]
        )]
      } else empty end)
    ],
    raw: {
      tools: $d.tools,
      file: $file,
      encryption: $enc,
      structure: $st,
      heuristics: $h
    }
  }
| if ($verdict_ids | length) > 0 then
    . + {verdict: {classification: "suspicious", score: 70, confidence: "medium", labels: $verdict_ids}}
  else . end
# The report topic of each section: what it is about.
| .sections |= map(.topic = {
    overview: "summary",
    keywords: "structure",
    structure: "structure",
    "outside-data": "embedded",
    actions: "code",
    javascript: "code",
    uris: "network",
    "embedded-files": "embedded",
    forms: "embedded",
    metadata: "metadata",
    warnings: "diagnostics"
  }[.id])
