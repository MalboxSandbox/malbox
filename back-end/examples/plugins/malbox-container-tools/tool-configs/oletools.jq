# Turns the JSON document of `oletools-report --artifacts DIR SAMPLE` (oletools wrapper in
# images/oletools: ftguess, oleid, msoffcrypto, olevba, mraptor, msodde, oleobj, rtfobj, olemeta)
# into a malbox report. malbox-container-tools fills in `plugin` and `schema_version`.

def yesno: if . then "Yes" else "No" end;
def plural($n; $word): "\($n) \($word)\(if $n == 1 then "" else "s" end)";
def table($columns; $rows): {type: "table", columns: $columns, rows: $rows, sortable: true, searchable: true};
def col($key; $label): {key: $key, label: $label};
def numcol($key; $label): {key: $key, label: $label, type: "number"};
def boolcol($key; $label): {key: $key, label: $label, type: "bool"};
def monocol($key; $label): {key: $key, label: $label, type: "mono"};
def callout($level; $text): {type: "callout", level: $level, text: $text};
def kv($pairs): {type: "kv", pairs: [$pairs[] | select(.value != null and .value != "")]};
def pair($key; $value): {key: $key, value: $value};
def mono($key; $value): {key: $key, value: $value, mono: true};
# section($items; f): f applied to $items, or nothing when $items is empty
def section($items; f): if ($items | length) > 0 then ($items | f) else empty end;
# network indicators of a {host, host_kind} record
def host_indicators($context):
  if .host_kind == "ipv4" then {kind: "network.ipv4", value: .host, context: $context}
  elif .host_kind == "domain" then {kind: "network.domain", value: .host, context: $context}
  else empty end;

# the wrapper always emits these objects; default them so a partial document still maps
{encryption: {}, file: {}, versions: {}, dde: {}, type: {}} + with_entries(select(.value != null))
| . as $r
| (.vba // {}) as $vba
| (.mraptor // {}) as $mr
| ($vba.modules // []) as $modules
| (.dde.fields // []) as $dde
| [$dde[] | select(.is_dde)] as $dde_links
| [$dde_links[] | select(.lolbin)] as $dde_lolbin
| (.external_relationships // []) as $rels
| [$rels[] | select(.remote_template)] as $remote_templates
| [$rels[] | select(.mhtml)] as $mhtml
| [$rels[] | select(.remote and (.remote_template | not) and .type != "hyperlink")] as $remote_rels
| (.packages // []) as $packages
| (.rtf_objects // []) as $rtf
| [$rtf[] | select(.equation_editor)] as $equation
| [$rtf[] | select(.ole2link)] as $ole2link
| [$ole2link[] | select((.urls // []) | length > 0)] as $ole2link_urls
| [($packages[] | select(.executable)), ($rtf[] | select(.executable))] as $exec_packages
| (($vba.xlm_macros // false) or (($vba.xlm_macrosheets // []) | length) > 0) as $xlm
| ($vba.stomping == true and ($vba.vba_macros // false)) as $stomping
| (.type_decrypted // .type) as $type

# Verdict rule:
# - malicious (score 90): VBA stomping (VBA source and P-code differ, a deliberate evasion
#   with no benign use), a DDE link whose command starts a command interpreter / LOLBin
#   (cmd, powershell, mshta, rundll32, ...), an external relationship to an "mhtml:" target
#   (CVE-2021-40444 pattern) or an RTF OLE2Link object carrying a URL (CVE-2017-0199).
# - suspicious (score 60): mraptor SUSPICIOUS (auto-exec macro that writes files or runs
#   commands), any DDE link, a remote template (attachedTemplate pointing at an http(s)/ftp
#   URL or UNC path), another remote external oleObject/frame/subDocument relationship,
#   Equation Editor objects (CVE-2017-11882/CVE-2018-0802), executable files embedded as
#   OLE packages, or Excel 4/XLM macro sheets.
# - otherwise no verdict: plain macros, hyperlinks and embedded documents are common in benign
#   files, and the absence of findings does not prove a document clean.
| ([
    (if $stomping then "vba-stomping" else empty end),
    (if ($dde_lolbin | length) > 0 then "dde-command-execution" else empty end),
    (if ($mhtml | length) > 0 then "mhtml-external-relationship" else empty end),
    (if ($ole2link_urls | length) > 0 then "rtf-ole2link" else empty end)
  ]) as $malicious
| ([
    (if $mr.suspicious == true then "mraptor-suspicious" else empty end),
    (if ($dde_links | length) > 0 then "dde" else empty end),
    (if ($remote_templates | length) > 0 then "remote-template" else empty end),
    (if ($remote_rels | length) > 0 then "remote-external-relationship" else empty end),
    (if ($equation | length) > 0 then "equation-editor-object" else empty end),
    (if ($exec_packages | length) > 0 then "embedded-executable" else empty end),
    (if $xlm then "xlm-macros" else empty end)
  ]) as $suspicious

| {
  summary: ([
      $type.longname,
      (if .encryption.encrypted then
         (if .encryption.decrypted then "encrypted (decrypted with default password)" else "encrypted" end)
       else empty end),
      (if ($modules | length) > 0 then
         plural($modules | length; "VBA module") + " (mraptor: \($mr.result // "n/a"))"
       elif $vba.vba_macros == true then "VBA macros" else empty end),
      (if $stomping then "VBA stomping" else empty end),
      (if $xlm then "XLM macros" else empty end),
      (if ($dde_links | length) > 0 then plural($dde_links | length; "DDE link") else empty end),
      (if ($remote_templates | length) > 0 then "remote template" else empty end),
      (if ($rels | length) > 0 then plural($rels | length; "external relationship") else empty end),
      (if ($packages | length) > 0 then plural($packages | length; "embedded package") else empty end),
      (if ($rtf | length) > 0 then plural($rtf | length; "RTF object") else empty end)
    ] | join(", ")),

  verdict: (
    if ($malicious | length) > 0 then
      {classification: "malicious", score: 90, confidence: "medium", labels: ($malicious + $suspicious)}
    elif ($suspicious | length) > 0 then
      {classification: "suspicious", score: 60, confidence: "medium", labels: $suspicious}
    else null end),

  ttps: ([
      (if ($dde_links | length) > 0 then
        {id: "T1559.002", name: "Inter-Process Communication: Dynamic Data Exchange",
         evidence: ($dde_links | map(.field) | join("\n"))} else empty end),
      (if ($remote_templates | length) > 0 then
        {id: "T1221", name: "Template Injection",
         evidence: ($remote_templates | map(.target) | join("\n"))} else empty end)
    ]),

  indicators: ([
      (($vba.iocs // [])[] as $ioc
        | ("olevba IOC" + (if $ioc.obfuscation then " (\($ioc.obfuscation)-decoded)" else "" end)) as $ctx
        | if $ioc.kind == "url" then
            {kind: "network.url", value: $ioc.value, context: $ctx}, ($ioc | host_indicators($ctx))
          elif $ioc.kind == "ipv4" then {kind: "network.ipv4", value: $ioc.value, context: $ctx}
          elif $ioc.kind == "email" then {kind: "network.email", value: $ioc.value, context: $ctx}
          elif $ioc.kind == "executable" then {kind: "file.name", value: $ioc.value, context: $ctx}
          else empty end),
      ($rels[] | select(.remote)
        | "external relationship (\(.type))" as $ctx
        | (if (.target | test("^(mhtml:)?(https?|ftp)://"; "i")) then
             {kind: "network.url", value: (.target | sub("^mhtml:"; ""; "i")), context: $ctx}
           else empty end),
          host_indicators($ctx)),
      ($dde[]
        | (if .is_dde and .command != null and .command != "" then
             {kind: "host.command_line", value: .command, context: "DDE link"} else empty end),
          ((.urls // [])[] | {kind: "network.url", value: .url, context: "DDE/field"}, host_indicators("DDE/field"))),
      ($packages[] | select((.filename // "") != "")
        | {kind: "file.name", value: .filename, context: "OLE package (\(.source))"}),
      ($rtf[] | select(.is_package and (.filename // "") != "")
        | {kind: "file.name", value: .filename, context: "RTF OLE package object \(.index)"}),
      ($rtf[] | .index as $i | (.urls // [])[]
        | {kind: "network.url", value: .url, context: "RTF OLE2Link object \($i)"},
          host_indicators("RTF OLE2Link object \($i)"))
    ] | unique_by([.kind, .value])),

  sections: [
    {
      id: "overview",
      title: "Document",
      blocks: [
        kv([
          pair("File format"; $type.longname),
          pair("Container"; $type.container),
          pair("Application"; $type.application),
          (if ($type.root_clsid // "") != "" then mono("Root CLSID"; "\($type.root_clsid) \($type.root_clsid_name // "")") else empty end),
          pair("Encrypted"; (if .encryption.encrypted then
              (if .encryption.decrypted then
                 "Yes, decrypted with \"\(.encryption.password)\" (\(plural(.encryption.layers; "layer")))"
               else "Yes, not decrypted: \(.encryption.error // "unknown password")" end)
            else "No" end)),
          pair("VBA macros"; ($vba.vba_macros // false | yesno)
            + (if ($modules | length) > 0 then " (\(plural($modules | length; "module")))" else "" end)),
          pair("XLM macros"; $xlm | yesno),
          (if $vba.vba_macros == true then pair("mraptor"; "\($mr.result) (\($mr.flags))") else empty end),
          (if $vba.vba_macros == true then pair("VBA stomping"; $stomping | yesno) else empty end),
          pair("DDE links / suspicious fields"; "\($dde_links | length) / \($dde | length)"),
          pair("External relationships"; "\($rels | length)"),
          pair("Embedded OLE objects / packages"; "\(.ole_objects // [] | length) / \($packages | length)"),
          (if $type.filetype == "RTF" then pair("RTF objects"; "\($rtf | length)") else empty end),
          pair("Extracted artifacts"; "\(.artifacts // [] | length)"),
          mono("SHA-256"; .file.sha256),
          pair("Size"; "\(.file.size) bytes"),
          pair("oletools"; .versions.oletools)
        ]),
        # Callouts are findings the UI lists as signals; their level follows the
        # verdict rule above: error = a malicious trigger, warn = a suspicious
        # trigger, info = notable. Parser problems are notes.
        (if $stomping then callout("error"; "VBA stomping: the VBA source code differs from the compiled P-code, the source shown may be a decoy.") else empty end),
        (if $mr.suspicious == true then
          callout("warn"; "mraptor: SUSPICIOUS (flags \($mr.flags)) - matches: \($mr.matches // [] | join(", "))") else empty end),
        ($dde_lolbin[] | callout("error"; "DDE link starts a command: \(.field)")),
        ($dde_links[] | select(.lolbin | not) | callout("warn"; "DDE link: \(.field)")),
        ($remote_templates[] | callout("warn"; "Remote template injection (\(.part)): \(.target)")),
        ($mhtml[] | callout("error"; "External \(.type) relationship to an mhtml: target (CVE-2021-40444 pattern): \(.target)")),
        ($remote_rels[] | select(.mhtml | not) | callout("warn"; "Remote external \(.type) relationship (\(.part)): \(.target)")),
        ($ole2link[] | callout(if (.urls // [] | length) > 0 then "error" else "info" end;
          "RTF object \(.index) is an OLE2Link object (CVE-2017-0199)"
          + (if (.urls // [] | length) > 0 then ": " + (.urls | map(.url) | join(", ")) else "" end))),
        ($equation[] | callout("warn"; "RTF object \(.index) is an Equation Editor object (CVE-2017-11882 / CVE-2018-0802)")),
        ((.ole_objects // [])[] | select((.clsid_desc // "") | test("CVE")) | callout("info"; "Embedded OLE object \(.source):\(.storage) has CLSID \(.clsid): \(.clsid_desc)")),
        ($exec_packages[] | callout("warn"; "Executable file embedded as OLE package: \(.filename)")),
        (if $xlm then callout("warn"; "Excel 4.0 / XLM macro sheet present.") else empty end),
        ((.custom_ui // [])[] | callout("info"; "customUI onLoad callback (macro or external reference): \(.)")),
        (if .encryption.encrypted and (.encryption.decrypted | not) then
          callout("note"; "The document is encrypted with a non-default password; its content was not analysed.") else empty end),
        ((.errors // [])[] | callout("note"; "\(.module) failed: \(.message)"))
      ]
    },
    section(.oleid // []; {
      id: "oleid",
      title: "oleid indicators",
      blocks: [table([col("name"; "Indicator"), col("value"; "Value"), col("risk"; "Risk"), col("description"; "Description")];
                     map({name, value, risk, description}))]
    }),
    section(.oleid_decrypted // []; {
      id: "oleid-decrypted",
      title: "oleid indicators (decrypted document)",
      blocks: [table([col("name"; "Indicator"), col("value"; "Value"), col("risk"; "Risk"), col("description"; "Description")];
                     map({name, value, risk, description}))]
    }),
    section($modules; {
      id: "vba-modules",
      title: "VBA modules",
      blocks: (
        [table([col("vba_filename"; "Module"), col("stream_path"; "Stream"), col("subfile"; "Container"),
                numcol("lines"; "Lines"), numcol("size"; "Characters"), monocol("sha256"; "SHA-256")];
               map({vba_filename, stream_path, subfile, lines, size, sha256}))]
        + [.[] | {type: "heading", level: 3, text: "\(.vba_filename) (\(.stream_path))"},
                 {type: "code", language: "vba", text: .code}]
      )
    }),
    section($vba.analysis // []; {
      id: "macro-analysis",
      title: "Macro analysis",
      blocks: [
        kv([($vba.counts // {} | to_entries[] | pair(.key | gsub("_"; " "); "\(.value)"))]),
        table([col("type"; "Type"), col("keyword"; "Keyword"), col("description"; "Description")]; .),
        (if ($vba.iocs // [] | length) > 0 then
          table([col("type"; "IOC type"), col("value"; "Value"), col("obfuscation"; "Decoded from")];
                $vba.iocs | map({type, value, obfuscation: (.obfuscation // "")}))
         else empty end),
        (if $vba.deobfuscation == "timeout" then
          callout("note"; "VBA expression deobfuscation timed out; VBA strings are missing.") else empty end)
      ]
    }),
    section($vba.decoded_strings // []; {
      id: "decoded-strings",
      title: "Decoded strings",
      blocks: [table([col("type"; "Encoding"), col("decoded"; "Decoded"), monocol("encoded"; "Encoded"),
                      boolcol("printable"; "Printable")];
                     map({type, decoded, encoded, printable: (.printable // false)}))]
    }),
    section(($vba.forms // []) + ($vba.form_strings // []); {
      id: "vba-forms",
      title: "VBA forms",
      blocks: [
        (if ($vba.forms // [] | length) > 0 then
          table([col("storage"; "Form"), col("name"; "Control"), col("caption"; "Caption"), col("value"; "Value"),
                 col("tag"; "Tag"), col("control_tip_text"; "Tip"), col("subfile"; "Container")];
                $vba.forms | map({storage, name: (.name // ""), caption: (.caption // ""), value: (.value // ""),
                                  tag: (.tag // ""), control_tip_text: (.control_tip_text // ""), subfile}))
         else empty end),
        (if ($vba.form_strings // [] | length) > 0 then
          table([col("stream_path"; "Stream"), col("string"; "String"), col("subfile"; "Container")];
                $vba.form_strings | map({stream_path, string, subfile}))
         else empty end)
      ]
    }),
    (if $xlm then {
      id: "xlm-macros",
      title: "XLM macros",
      blocks: [
        (if ($vba.xlm // [] | length) > 0 then {type: "code", language: "text", text: ($vba.xlm | join("\n"))} else empty end),
        (if ($vba.xlm_macrosheets // [] | length) > 0 then
          table([col("part"; "Macro sheet part"), col("content_type"; "Content type")]; $vba.xlm_macrosheets)
         else empty end)
      ]
    } else empty end),
    (if ($vba.pcode // "") != "" then {
      id: "vba-pcode",
      title: "VBA P-code",
      blocks: [
        (if $vba.pcode_truncated then callout("note"; "P-code disassembly truncated to 1,000,000 characters.") else empty end),
        {type: "code", language: "text", text: $vba.pcode}
      ]
    } else empty end),
    (if $vba.vba_macros == true then {
      id: "mraptor",
      title: "mraptor",
      blocks: [
        kv([
          pair("Result"; $mr.result),
          mono("Flags"; $mr.flags),
          pair("Auto-execution (A)"; "\($mr.autoexec | yesno)" + (if $mr.autoexec_match then ": \($mr.autoexec_match)" else "" end)),
          pair("Writes to file system (W)"; "\($mr.write | yesno)" + (if $mr.write_match then ": \($mr.write_match)" else "" end)),
          pair("Executes file/command (X)"; "\($mr.execute | yesno)" + (if $mr.execute_match then ": \($mr.execute_match)" else "" end))
        ])
      ]
    } else empty end),
    section($dde; {
      id: "dde",
      title: "DDE links and fields",
      blocks: [table([col("field"; "Field / link"), boolcol("is_dde"; "DDE"), col("command"; "Command"),
                      boolcol("lolbin"; "Starts interpreter")];
                     map({field, is_dde, command: (.command // ""), lolbin}))]
    }),
    section($rels + ($r.custom_ui // []); {
      id: "external-relationships",
      title: "External relationships",
      blocks: [
        (if ($rels | length) > 0 then
          table([col("type"; "Type"), col("target"; "Target"), col("part"; "Part"), boolcol("remote"; "Remote"),
                 boolcol("remote_template"; "Remote template"), boolcol("flagged_by_oleobj"; "Flagged by oleobj")];
                $rels | map({type, target, part, remote, remote_template, flagged_by_oleobj}))
         else empty end),
        (if ($r.custom_ui // [] | length) > 0 then
          table([col("on_load"; "customUI onLoad")]; $r.custom_ui | map({on_load: .}))
         else empty end)
      ]
    }),
    section(($r.ole_objects // []) + $packages + ($r.embedded_parts // []); {
      id: "embedded-objects",
      title: "Embedded objects",
      blocks: [
        (if ($packages | length) > 0 then
          table([col("filename"; "File name"), col("src_path"; "Source path"), col("temp_path"; "Temp path"),
                 numcol("size"; "Size"), boolcol("executable"; "Executable"), col("source"; "Container"),
                 col("stream_path"; "Stream"), col("artifact"; "Artifact"), monocol("sha256"; "SHA-256")];
                $packages | map({filename, src_path, temp_path, size, executable, source, stream_path,
                                 artifact: (.artifact // (if .is_link then "(linked)" else "" end)),
                                 sha256: (.sha256 // "")}))
         else empty end),
        (if ($r.ole_objects // [] | length) > 0 then
          table([col("source"; "Container"), col("storage"; "Storage"), col("clsid"; "CLSID"), col("clsid_desc"; "Object type")];
                $r.ole_objects | map({source, storage, clsid, clsid_desc: (.clsid_desc // "")}))
         else empty end),
        (if ($r.embedded_parts // [] | length) > 0 then
          table([col("part"; "Embedded part"), numcol("size"; "Size"), col("artifact"; "Artifact"), monocol("sha256"; "SHA-256")];
                $r.embedded_parts | map({part, size, artifact: (.artifact // ""), sha256}))
         else empty end)
      ]
    }),
    section($rtf; {
      id: "rtf-objects",
      title: "RTF objects",
      blocks: [table([numcol("index"; "#"), col("start"; "Offset"), col("format"; "Format"), col("class_name"; "Class"),
                      col("clsid_desc"; "CLSID description"), numcol("data_size"; "Data size"),
                      boolcol("is_package"; "Package"), col("filename"; "File name"), col("file_type"; "File type"),
                      boolcol("executable"; "Executable"), col("notes"; "Notes"), col("artifact"; "Artifact"),
                      monocol("sha256"; "SHA-256")];
                     map({index, start,
                          format: (.format // (if .is_ole then "" else "not well-formed OLE" end)),
                          class_name: (.class_name // ""),
                          clsid_desc: (if .clsid then "\(.clsid) \(.clsid_desc // "")" else "" end),
                          data_size: (.data_size // .raw_size), is_package, filename: (.filename // ""),
                          file_type: (.file_type // ""), executable,
                          notes: ([(if .equation_editor then "Equation Editor (CVE-2017-11882)" else empty end),
                                   (if .ole2link then "OLE2Link (CVE-2017-0199)" else empty end),
                                   (if .modified_extension then "modified file extension" else empty end),
                                   ((.urls // [])[] | .url)] | join("; ")),
                          artifact: (.artifact // ""), sha256: (.sha256 // "")}))]
    }),
    (($r.metadata // {}) as $meta
     | [["summary_information", "SummaryInformation"],
        ["document_summary_information", "DocumentSummaryInformation"],
        ["ooxml_core", "OOXML core properties"],
        ["ooxml_app", "OOXML application properties"],
        ["ooxml_custom", "OOXML custom properties"]]
     | map(select(($meta[.[0]] // {}) | length > 0) | {title: .[1], props: $meta[.[0]]})
     | section(.; {
         id: "metadata",
         title: "Document properties",
         blocks: [.[] | {type: "heading", level: 3, text: .title},
                        kv([.props | to_entries[] | pair(.key; .value | tostring)])]
       })),
    section(.artifacts // []; {
      id: "artifacts",
      title: "Extracted artifacts",
      blocks: [table([col("name"; "File"), numcol("size"; "Size"), col("source"; "Extracted by"), monocol("sha256"; "SHA-256")];
                     map({name, size, source, sha256}))]
    }),
    section(.warnings // []; {
      id: "warnings",
      title: "Parser warnings",
      blocks: [table([col("message"; "Message")]; map({message: .}))]
    })
  ],

  raw: {versions, file, type, type_decrypted, encryption,
        vba: ($vba | del(.modules, .pcode, .analysis, .decoded_strings, .forms, .form_strings, .xlm)),
        mraptor: $mr, dde: .dde, errors}
}
| if .verdict == null then del(.verdict) else . end
| .raw |= with_entries(select(.value != null))
# The report topic of each section: what it is about.
| .sections |= map(.topic = {
    overview: "summary",
    oleid: "detections",
    "oleid-decrypted": "detections",
    "vba-modules": "code",
    "macro-analysis": "detections",
    "decoded-strings": "strings",
    "vba-forms": "embedded",
    "xlm-macros": "code",
    "vba-pcode": "code",
    mraptor: "detections",
    dde: "embedded",
    "external-relationships": "embedded",
    "embedded-objects": "embedded",
    "rtf-objects": "embedded",
    metadata: "metadata",
    artifacts: "embedded",
    warnings: "diagnostics"
  }[.id])
