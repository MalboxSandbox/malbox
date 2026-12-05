# Turns pe-report's JSON document (`pe-report <sample>` output, pefile-based)
# into a malbox report. malbox-container-tools fills in `plugin` and
# `schema_version`.
#
# No verdict: the anomalies are heuristics (packers, W+X sections, odd entry
# points, ...) that plenty of clean software trips; they are reported as
# callouts and a table, never turned into a classification.

def str: if type == "string" then . elif type == "array" then map("\(.)") | join(", ") else "\(.)" end;
def kvp($k; $v; $mono):
  if $v == null or $v == "" or $v == [] then empty
  else {key: $k, value: ($v | str)} + (if $mono then {mono: true} else {} end) end;
def kvp($k; $v): kvp($k; $v; false);
def pretty: split("_") | join(" ");
# Every scalar/array field of an object as a kv pair (keys made readable).
def kvobj: [to_entries[] | select(.value | type != "object") | kvp(.key | pretty; .value; true)];
def kv($pairs): if ($pairs | length) > 0 then {type: "kv", pairs: $pairs} else empty end;
def col($k; $l): {key: $k, label: $l};
def num($k; $l): {key: $k, label: $l, type: "number"};
def bool($k; $l): {key: $k, label: $l, type: "bool"};
def hexc($k; $l): {key: $k, label: $l, type: "hex"};
def mono($k; $l): {key: $k, label: $l, type: "mono"};
def dt($k; $l): {key: $k, label: $l, type: "datetime"};
def table($cols; $rows):
  if ($rows | length) > 0
  then {type: "table", columns: $cols, rows: $rows, sortable: true, searchable: true}
  else empty end;
def section($id; $title; $blocks):
  if ($blocks | length) > 0 then {id: $id, title: $title, blocks: $blocks} else empty end;
# A section that starts collapsed (long listings).
def collapsed($id; $title; $blocks): section($id; $title; $blocks) | .collapsed = true;
# "0x…" (as the wrapper writes offsets) as a number.
def unhex: ltrimstr("0x") | ascii_downcase | explode
  | reduce .[] as $c (0; . * 16 + (if $c >= 97 then $c - 87 else $c - 48 end));
# A hex dump of a wrapper byte excerpt {offset, bytes_b64}.
def hexdump: {type: "hex", bytes_b64: .bytes_b64, offset: (.offset | unhex)};
def sevrank: if . == "high" then 0 elif . == "medium" then 1 elif . == "low" then 2 elif . == "info" then 3 else 4 end;

(.sections // []) as $secs
| (.imports // []) as $imports
| ([$imports[] | .functions | length] | add // 0) as $nimports
# jaq errors on `null | .key`: every nested optional object is defaulted to {} first.
| ((.exports // {}).functions // []) as $exports
| (.resources // []) as $res
| (.debug // []) as $debug
| (.anomalies // [] | sort_by(.severity | sevrank)) as $anomalies
| (.authenticode // {}) as $sig
| ($sig.certificates // []) as $certs
| ([$certs[] | select(.role == "signer")] | first // {}) as $signer
| ((.version_info // {}).strings // []) as $vstrings
| (($vstrings[0] // {}).entries // {}) as $vs
| ((.headers // {}).file // {}) as $fh
| ((.headers // {}).optional // {}) as $oh
| ([$sig.signatures[]? | {level: "primary", s: .}, ((.nested // [])[] | {level: "nested", s: .})]) as $sigs
| ([$sigs[] | .s.digest_matches | select(. != null)]) as $matches
| (if $sig.present != true then "unsigned"
   elif ($matches | length) > 0 and all($matches[]; .) then "digest matches"
   elif ($matches | any(. == false)) then "digest MISMATCH"
   else "digest not checked" end) as $sigstate
| {
  summary: (
    "\(.type.description // "PE"), \($secs | length) sections, \($nimports) imports, "
    + "\($exports | length) exports, "
    + (if $sig.present != true then "unsigned"
       elif $signer.subject then "signed by \($signer.subject) (not verified, \($sigstate))"
       else "signature present but signer unknown (\($sigstate))" end)
    + ", \($anomalies | length) anomalies (\([$anomalies[] | select(.severity == "high")] | length) high)"
  ),
  indicators: ([
    (.hashes.imphash // empty | {kind: "file.pe.imphash", value: ., context: "PE import hash"}),
    ($debug[] | .pdb_path // empty | select(. != "")
      | {kind: "file.pe.pdb_path", value: ., context: "CodeView debug entry"}),
    # Capped so a DLL exporting thousands of symbols does not flood the IOC list.
    ($exports[:500][] | .name // empty
      | {kind: "file.pe.export", value: ., context: "export of \($exports | length) total"}),
    ($certs[]
      | ({kind: "file.cert.thumbprint", value: .sha1, context: "Authenticode \(.role) certificate SHA-1 (not verified)"},
         {kind: "file.cert.thumbprint", value: .sha256, context: "Authenticode \(.role) certificate SHA-256 (not verified)"},
         {kind: "file.cert.subject", value: .subject, context: "Authenticode \(.role) certificate (not verified)"})),
    ($vstrings[] | .entries | (.OriginalFilename // empty | {kind: "file.name", value: ., context: "version info OriginalFilename"}),
                             (.InternalName // empty | {kind: "file.name", value: ., context: "version info InternalName"}))
  ] | map(select(.value != null and .value != "")) | unique_by([.kind, .value])),
  sections: [
    {
      id: "overview",
      title: "PE file",
      blocks: [
        kv([
          kvp("Type"; .type.description),
          kvp("File size"; .file.size),
          kvp("MD5"; .file.md5; true),
          kvp("SHA-1"; .file.sha1; true),
          kvp("SHA-256"; .file.sha256; true),
          kvp("Entropy"; .file.entropy),
          kvp("Imphash"; .hashes.imphash; true),
          kvp("Exphash"; .hashes.exphash; true),
          kvp("Rich header hash"; .hashes.rich_header_hash; true),
          kvp("Machine"; if $fh.machine then "\($fh.machine_name // "unknown") (\($fh.machine))" else null end),
          kvp("Compile timestamp"; if $fh.timestamp != null then "\($fh.timestamp_utc // "invalid") (raw \($fh.timestamp))" else null end),
          kvp("Linker version"; $oh.linker_version),
          kvp("Subsystem"; $oh.subsystem_name),
          kvp("Entry point"; if $oh.entry_point then "\($oh.entry_point) (\($oh.entry_point_section // "outside sections"))" else null end; true),
          kvp("Image base"; $oh.image_base; true),
          kvp("Checksum"; if $oh.checksum then "stored \($oh.checksum), computed \($oh.checksum_computed // "?")"
                          + (if $oh.checksum_valid == true then " (valid)" elif $oh.checksum_valid == false then " (mismatch)" else "" end)
                          else null end; true),
          kvp("DLL characteristics"; $oh.dll_characteristics_flags),
          kvp("Original filename"; $vs.OriginalFilename; true),
          kvp("Internal name"; $vs.InternalName; true),
          kvp("Product"; $vs.ProductName),
          kvp("Company"; $vs.CompanyName),
          kvp("File version"; $vs.FileVersion),
          kvp("PDB path"; [$debug[] | .pdb_path // empty]; true),
          kvp("Signature"; if $sig.present == true then "present, \($sigstate), signer \($signer.subject // "unknown") (NOT verified)" else "none" end),
          kvp(".NET runtime"; (.dotnet // {}).metadata_version),
          kvp("Overlay"; if (.overlay // {}).size_excluding_signature > 0
                         then "\(.overlay.size_excluding_signature) bytes (excluding signature) from \(.overlay.offset)"
                         else null end),
          kvp("pefile"; .tool.pefile)
        ]),
        # Callouts are findings the UI lists as signals (warn = suspicious,
        # info = notable): high-severity anomalies are suspicious, medium ones
        # notable, low ones stay in the table. Parse errors are notes.
        ($anomalies[] | select(.severity == "high") | {type: "callout", level: "warn", text: .description}),
        ($anomalies[] | select(.severity == "medium") | {type: "callout", level: "info", text: .description}),
        ((.errors // [])[] | {type: "callout", level: "note", text: "Parse error: \(.)"}),
        table([col("severity"; "Severity"), col("id"; "Anomaly"), col("description"; "Description")]; $anomalies)
      ]
    },
    (if .headers then section("headers"; "Headers"; [
      {type: "heading", level: 3, text: "File header"}, kv($fh | kvobj),
      {type: "heading", level: 3, text: "Optional header"}, kv($oh | kvobj),
      {type: "heading", level: 3, text: "DOS header"}, kv(.headers.dos // {} | kvobj)
    ]) else empty end),
    collapsed("data-directories"; "Data directories"; [
      table([num("index"; "#"), col("name"; "Directory"), hexc("rva"; "RVA / offset"), num("size"; "Size"), col("section"; "Section")];
            [(.data_directories // [])[] | select(.present) | {index, name, rva, size, section: (.section // "")}])
    ]),
    section("sections"; "Sections"; [
      table([num("index"; "#"), col("name"; "Name"), hexc("virtual_address"; "VA"), num("virtual_size"; "Virtual size"),
             hexc("raw_offset"; "Raw offset"), num("raw_size"; "Raw size"), col("permissions"; "Perms"),
             num("entropy"; "Entropy"), col("flags"; "Characteristics"), mono("md5"; "MD5")];
            [$secs[] | {index, name, virtual_address, virtual_size, raw_offset, raw_size, permissions, entropy, md5,
                        flags: ("\(.characteristics) " + (.characteristics_flags | join(" ")))}])
    ]),
    (.entry_point_bytes as $ep | if $ep then section("entry-point"; "Entry point bytes"; [
      kv([kvp("RVA"; $ep.rva; true), kvp("File offset"; $ep.offset; true), kvp("Bytes shown"; $ep.size)]),
      ($ep | hexdump)
    ]) else empty end),
    collapsed("imports"; "Imports"; [
      table([col("dll"; "DLL"), col("function"; "Function"), num("ordinal"; "Ordinal"), num("hint"; "Hint"),
             hexc("iat_address"; "IAT address"), bool("delay_load"; "Delay-load")];
            [$imports[] | . as $d | .functions[]
              | {dll: $d.dll, function: (.name // "ordinal \(.ordinal)"), ordinal, hint, iat_address, delay_load: $d.delay_load}]),
      (if (.bound_imports // [] | length) > 0 then
        {type: "heading", level: 3, text: "Bound imports"},
        table([col("dll"; "DLL"), dt("timestamp_utc"; "Timestamp (UTC)"), col("forwarders"; "Forwarder refs")];
              [.bound_imports[] | {dll, timestamp_utc, forwarders: (.forwarder_refs | join(", "))}])
       else empty end)
    ]),
    section("suspicious-imports"; "Notable imported APIs"; [
      table([col("group"; "Group"), num("count"; "Count"), col("functions"; "Functions")];
            [(.suspicious_imports // [])[] | {group, count: (.functions | length), functions: (.functions | join(", "))}])
    ]),
    (.exports as $e | [
      (if $e then kv([kvp("DLL name"; $e.dll_name; true), kvp("Timestamp"; "\($e.timestamp_utc) (raw \($e.timestamp))"),
                      kvp("Version"; $e.version), kvp("Ordinal base"; $e.ordinal_base),
                      kvp("Functions"; $e.number_of_functions), kvp("Names"; $e.number_of_names)]) else empty end),
      table([num("ordinal"; "Ordinal"), mono("name"; "Name"), hexc("rva"; "RVA"), col("section"; "Section"), col("forwarder"; "Forwarder")];
            [$exports[] | {ordinal, name: (.name // ""), rva, section: (.section // ""), forwarder: (.forwarder // "")}])
    ] as $blocks
    | if ($exports | length) > 100 then collapsed("exports"; "Exports"; $blocks) else section("exports"; "Exports"; $blocks) end),
    collapsed("resources"; "Resources"; [
      table([col("type"; "Type"), col("name"; "Name"), col("language"; "Language"), col("sublanguage"; "Sublanguage"),
             hexc("offset"; "Offset"), num("size"; "Size"), num("entropy"; "Entropy"), col("magic"; "Detected"), mono("md5"; "MD5")];
            [$res[] | {type: (.type | str), name: (.name | str), language: (.language // "\(.language_id)"),
                       sublanguage: (.sublanguage // ""), offset: (.offset // ""), size, entropy, magic: (.magic // ""),
                       md5: (.md5 // .error // "")}])
    ]),
    ((.version_info // {}) as $v | section("version-info"; "Version info"; [
      ($vstrings[] | {type: "heading", level: 3, text: "StringFileInfo \(.lang_codepage)"},
                     kv([.entries | to_entries[] | kvp(.key; .value)])),
      (if ($v.translations // [] | length) > 0 then kv([kvp("Translations"; $v.translations; true)]) else empty end),
      (if $v.fixed then {type: "heading", level: 3, text: "Fixed file info"}, kv($v.fixed | kvobj) else empty end)
    ])),
    section("debug"; "Debug directory"; [
      table([col("type_name"; "Type"), dt("timestamp_utc"; "Timestamp (UTC)"), num("size"; "Size"), hexc("offset"; "Offset"),
             mono("pdb_path"; "PDB path"), mono("guid"; "GUID"), num("age"; "Age")];
            [$debug[] | {type_name: (.type_name // "\(.type)"), timestamp_utc: (.timestamp_utc // ""), size, offset,
                         pdb_path: (.pdb_path // ""), guid: (.guid // .pdb_signature // ""), age}])
    ]),
    ((.tls // {}) as $t | section("tls"; "TLS"; [
      (if ($t | length) > 0 then kv($t | kvobj) else empty end),
      table([hexc("va"; "Callback VA"), hexc("rva"; "RVA"), col("section"; "Section")];
            [($t.callbacks // [])[] | {va, rva, section: (.section // "outside sections")}])
    ])),
    (.rich_header as $r | collapsed("rich-header"; "Rich header"; [
      (if $r then
        (if $r.checksum_valid == false then {type: "callout", level: "info", text: "Rich header checksum is invalid"} else empty end),
        kv([kvp("Offset"; $r.offset; true), kvp("XOR key"; $r.key; true), kvp("Checksum"; $r.checksum; true),
            kvp("Checksum valid"; $r.checksum_valid), kvp("Hash (MD5)"; $r.hash_md5; true)]),
        table([num("product_id"; "Product ID"), num("build"; "Build"), num("count"; "Count"), col("comp_id"; "Comp ID")]; $r.entries)
       else empty end)
    ])),
    section("signature"; "Authenticode signature"; [
      (if $sig.present == true then
        {type: "callout", level: "note", text: "The signature and certificate chain are NOT verified; only the signed Authenticode digest is compared with the file."},
        kv([kvp("Certificate table offset"; $sig.offset; true), kvp("Size"; $sig.size), kvp("Within file"; $sig.within_file),
            kvp("At end of file"; $sig.at_end_of_file), kvp("Digest"; $sigstate)]),
        ($sig.errors // [] | .[] | {type: "callout", level: "note", text: "Signature parse error: \(.)"}),
        table([col("level"; "Signature"), col("digest_algorithm"; "Digest"), col("digest_matches"; "Digest matches file"),
               col("signer"; "Signer"), dt("signing_time"; "Signing time"), dt("countersignature_time"; "Timestamp"),
               col("program_name"; "Program"), col("more_info_url"; "URL"), mono("digest"; "Signed digest")];
              [$sigs[] | .level as $l | .s | {level: $l, digest_algorithm: (.digest_algorithm // ""),
                 digest_matches: (if .digest_matches == null then "not checked" else (.digest_matches | str) end),
                 signer: (.signer_subject // ""), signing_time: (.signing_time // ""),
                 countersignature_time: (.countersignature_time // ""), program_name: (.program_name // ""),
                 more_info_url: (.more_info_url // ""), digest: (.digest // "")}]),
        {type: "heading", level: 3, text: "Certificates"},
        table([col("role"; "Role"), col("subject"; "Subject"), col("issuer"; "Issuer"), hexc("serial"; "Serial"),
               dt("not_before"; "Valid from"), dt("not_after"; "Valid to"), col("key"; "Key"), col("usage"; "EKU"),
               mono("sha1"; "SHA-1"), mono("sha256"; "SHA-256")];
              [$certs[] | {role, subject, issuer, serial, not_before, not_after, sha1, sha256,
                           key: "\(.public_key) \(.public_key_bits // "")",
                           usage: (.extended_key_usage | join(", "))}])
       else empty end)
    ]),
    (.dotnet as $n | section("dotnet"; ".NET"; [
      (if $n then
        kv([kvp("CLR header version"; $n.runtime_version), kvp("Metadata version"; $n.metadata_version),
            kvp("Flags"; "\($n.flags) \($n.flags_names | join(" "))"; true), kvp("Entry point token"; $n.entry_point; true),
            kvp("Metadata"; "\($n.metadata_rva) (\($n.metadata_size) bytes)"; true),
            kvp("Resources"; "\($n.resources_rva) (\($n.resources_size) bytes)"; true),
            kvp("Strong name signature"; "\($n.strong_name_signature_rva) (\($n.strong_name_signature_size) bytes)"; true)]),
        table([col("name"; "Stream"), hexc("offset"; "Offset"), num("size"; "Size")]; $n.streams)
       else empty end)
    ])),
    (.overlay as $o | section("overlay"; "Overlay"; [
      (if $o then kv([kvp("Offset"; $o.offset; true), kvp("Size"; $o.size), kvp("Contains signature"; $o.contains_signature),
                      kvp("Size excluding signature"; $o.size_excluding_signature),
                      kvp("Detected (excluding signature)"; $o.magic_excluding_signature),
                      kvp("Entropy"; $o.entropy), kvp("Detected"; $o.magic), kvp("MD5"; $o.md5; true),
                      kvp("SHA-256"; $o.sha256; true)]),
        (.overlay_bytes // empty | hexdump)
       else empty end)
    ])),
    collapsed("load-config"; "Load configuration"; [
      (if .load_config then kv(.load_config | kvobj) else empty end)
    ]),
    collapsed("warnings"; "Parser warnings"; [
      table([col("source"; "Source"), col("message"; "Message")];
            [((.errors // [])[] | {source: "pe-report", message: .}), ((.warnings // [])[] | {source: "pefile", message: .})])
    ])
  ],
  raw: {tool, file, type, hashes}
}
# The report topic of each section: what it is about.
| .sections |= map(.topic = {
    overview: "summary",
    headers: "structure",
    "data-directories": "structure",
    sections: "structure",
    "entry-point": "structure",
    imports: "imports",
    "suspicious-imports": "imports",
    exports: "imports",
    resources: "embedded",
    "rich-header": "structure",
    "version-info": "metadata",
    debug: "structure",
    tls: "structure",
    signature: "signatures",
    dotnet: "structure",
    overlay: "embedded",
    "load-config": "structure",
    warnings: "diagnostics"
  }[.id])
