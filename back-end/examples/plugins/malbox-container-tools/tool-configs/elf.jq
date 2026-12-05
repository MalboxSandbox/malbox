# Turns the JSON document of `elf-report <sample>` (LIEF-based ELF structure report,
# images/elf/elf-report.py) into a malbox report.
# malbox-container-tools fills in `plugin` and `schema_version`.
# No verdict: structural anomalies (packing, RWX, stripped, ...) are common in benign
# binaries too, so they are reported as findings only.

def yn: if . == null then "unknown" elif . then "yes" else "no" end;
def list: if length > 0 then join(", ") else "none" end;
def rank: {"high": 0, "medium": 1, "low": 2, "info": 3}[.] // 4;
def count($n; $one; $many): "\($n) \(if $n == 1 then $one else $many end)";
def table($columns; $rows): {type: "table", columns: $columns, rows: $rows, sortable: true, searchable: true};
def num($key; $label): {key: $key, label: $label, type: "number"};
def col($key; $label): {key: $key, label: $label};
def hex($key; $label): {key: $key, label: $label, type: "hex"};
def mono($key; $label): {key: $key, label: $label, type: "mono"};
# "0x…" (as the wrapper writes offsets) as a number.
def unhex: ltrimstr("0x") | ascii_downcase | explode
  | reduce .[] as $c (0; . * 16 + (if $c >= 97 then $c - 87 else $c - 48 end));
# A hex dump of a wrapper byte excerpt {offset, bytes_b64}.
def hexdump: {type: "hex", bytes_b64: .bytes_b64, offset: (.offset | unhex)};

def symbol_columns:
  [mono("name"; "Name"), col("demangled"; "Demangled"), col("type"; "Type"), col("binding"; "Binding"),
   col("visibility"; "Visibility"), col("section"; "Section"), hex("value"; "Value"), num("size"; "Size"),
   col("version"; "Version")];
def symbol_rows:
  map({name, demangled: (.demangled // ""), type, binding, visibility, section, value, size,
       version: (.version // "")});
# Symbol listings can run to tens of thousands of rows: $collapsed starts the
# section closed.
def symbol_section($id; $title; $symbols; $total; $collapsed):
  if ($symbols | length) > 0 then
    {id: $id, title: $title, collapsed: $collapsed, blocks: [
      (if $total > ($symbols | length) then
         {type: "callout", level: "note", text: "Showing \($symbols | length) of \($total) symbols."}
       else empty end),
      table(symbol_columns; $symbols | symbol_rows)
    ]}
  else empty end;

. as $r
| ($r.security // {}) as $sec
| ($r.packer // {}) as $pk
| ($r.anomalies // [] | sort_by(.severity | rank)) as $anomalies
| [$r.dynamic_symbols[] | select(.imported)] as $imports
| [$r.dynamic_symbols[] | select(.exported)] as $exports
| [$r.dynamic_symbols[] | select((.imported or .exported) | not)] as $other_dynamic
| ([$r.notes[] | select(.type == "GNU_BUILD_ID") | .decoded] | .[0]) as $build_id
| ($r.header.file_type
   + (if $r.header.file_type == "DYN" then (if $sec.pie then " (PIE)" else " (shared object)" end) else "" end))
  as $kind
| {
  summary: (
    "\($r.header.class) \($r.header.machine) \($kind), \($sec.linking), "
    + "\(count($r.libraries | length; "library"; "libraries")), \(count($imports | length; "import"; "imports")), "
    + "\(count($exports | length; "export"; "exports")), \(count($anomalies | length; "anomaly"; "anomalies"))"
    + (if $pk.packer then "; packed with \($pk.packer)"
       elif ([$anomalies[] | select(.severity == "high")] | length) > 0
       then "; \([$anomalies[] | select(.severity == "high")][0].description)"
       else "" end)
  ),
  indicators: (
    [if $r.soname then {kind: "file.name", value: $r.soname, context: "ELF SONAME"} else empty end]
    | unique_by([.kind, .value])
  ),
  sections: [
    {
      id: "overview",
      title: "ELF file",
      blocks: ([
        {type: "kv", pairs: ([
          {key: "File", value: $r.file.name, mono: true},
          {key: "Size", value: "\($r.file.size) bytes"},
          {key: "MD5", value: $r.file.md5, mono: true},
          {key: "SHA1", value: $r.file.sha1, mono: true},
          {key: "SHA256", value: $r.file.sha256, mono: true},
          {key: "Entropy", value: "\($r.file.entropy)"},
          {key: "Format", value: "\($r.header.class) \($r.header.endianness)-endian, \($r.header.os_abi)"},
          {key: "Machine", value: $r.header.machine},
          {key: "Type", value: $kind},
          {key: "Entry point", value: $r.header.entry_point, mono: true},
          (if $r.interpreter then {key: "Interpreter", value: $r.interpreter, mono: true} else empty end),
          (if $r.soname then {key: "SONAME", value: $r.soname, mono: true} else empty end),
          (if $build_id then {key: "Build ID", value: $build_id, mono: true} else empty end),
          {key: "Linking", value: $sec.linking},
          {key: "PIE", value: ($sec.pie | yn)},
          {key: "NX", value: ($sec.nx | yn)},
          {key: "RELRO", value: $sec.relro},
          {key: "Stack canary", value: ($sec.stack_canary | yn)},
          {key: "FORTIFY", value: (($sec.fortify | yn)
            + (if ($sec.fortified_functions | length) > 0 then " (\($sec.fortified_functions | length) functions)" else "" end))},
          {key: "Stripped", value: ($sec.stripped | yn)},
          {key: "Executable stack", value: $sec.executable_stack},
          {key: "Text relocations", value: ($sec.text_relocations | yn)},
          {key: "CET (IBT / SHSTK)", value: "\($sec.cet_ibt | yn) / \($sec.cet_shstk | yn)"},
          (if ($r.rpath | length) > 0 then {key: "RPATH", value: ($r.rpath | join(":")), mono: true} else empty end),
          (if ($r.runpath | length) > 0 then {key: "RUNPATH", value: ($r.runpath | join(":")), mono: true} else empty end),
          {key: "Packer", value: ($pk.packer // "none detected")},
          (if $r.overlay then
            {key: "Overlay", value: "\($r.overlay.size) bytes at \($r.overlay.offset) (entropy \($r.overlay.entropy))"}
           else empty end),
          {key: "Segments / sections", value: "\($r.segments | length) / \($r.sections | length)"},
          {key: "Symbols (dynamic / static)", value: "\($r.dynamic_symbols_total) / \($r.static_symbols_total)"},
          {key: "Relocations", value: "\($r.relocations_total)"},
          {key: "LIEF", value: $r.tool.lief_version}
        ])}
      ]
      # Callouts are findings the UI lists as signals (warn = suspicious,
      # info = notable): high-severity anomalies are suspicious, medium ones
      # notable; none alone makes the file malicious.
      + [$anomalies[] | select(.severity == "high") | {type: "callout", level: "warn", text: .description}]
      + [$anomalies[] | select(.severity == "medium") | {type: "callout", level: "info", text: .description}]
      + (if ($anomalies | length) > 0 then
          [table([col("severity"; "Severity"), col("id"; "Heuristic"), col("description"; "Description")]; $anomalies)]
         else [] end)
      + [$r.warnings[] | {type: "callout", level: "note", text: "Parser warning: \(.)"}])
    },
    {
      id: "header",
      title: "ELF header",
      blocks: [
        {type: "kv", pairs: [
          {key: "Class", value: $r.header.class},
          {key: "Endianness", value: $r.header.endianness},
          {key: "OS/ABI", value: $r.header.os_abi},
          {key: "ABI version", value: "\($r.header.abi_version)"},
          {key: "Identity version", value: $r.header.identity_version},
          {key: "Type", value: $r.header.file_type},
          {key: "Machine", value: $r.header.machine},
          {key: "Object file version", value: $r.header.object_file_version},
          {key: "Entry point", value: $r.header.entry_point, mono: true},
          {key: "Processor flags", value: ($r.header.flags
            + (if ($r.header.flags_list | length) > 0 then " (\($r.header.flags_list | join(", ")))" else "" end)), mono: true},
          {key: "ELF header size", value: "\($r.header.header_size)"},
          {key: "Program header offset", value: $r.header.program_header_offset, mono: true},
          {key: "Program header entry size", value: "\($r.header.program_header_entry_size)"},
          {key: "Program header count", value: "\($r.header.program_header_count)"},
          {key: "Section header offset", value: $r.header.section_header_offset, mono: true},
          {key: "Section header entry size", value: "\($r.header.section_header_entry_size)"},
          {key: "Section header count", value: "\($r.header.section_header_count)"},
          {key: "Section name table index", value: "\($r.header.section_name_table_index)"}
        ]}
      ]
    },
    (if ($r.segments | length) > 0 then
      {id: "segments", title: "Segments", blocks: [
        table([num("index"; "#"), col("type"; "Type"), col("flags"; "Flags"), hex("offset"; "Offset"),
               hex("virtual_address"; "Virtual address"), hex("physical_address"; "Physical address"),
               num("file_size"; "File size"), num("memory_size"; "Memory size"), hex("alignment"; "Alignment"),
               num("entropy"; "Entropy"), col("sections"; "Sections")];
              $r.segments | map(.sections |= join(" ")))
      ]}
     else empty end),
    (if ($r.sections | length) > 0 then
      {id: "sections", title: "Sections", blocks: [
        table([num("index"; "#"), col("name"; "Name"), col("type"; "Type"), col("flags"; "Flags"),
               hex("address"; "Address"), hex("offset"; "Offset"), num("size"; "Size"), num("entry_size"; "Entry size"),
               num("alignment"; "Alignment"), num("link"; "Link"), num("info"; "Info"), num("entropy"; "Entropy")];
              $r.sections | map(del(.flags_list)))
      ]}
     else empty end),
    (if $r.entry_point_bytes or $r.overlay_bytes then
      {id: "raw-bytes", title: "Entry point and overlay bytes", blocks: [
        ($r.entry_point_bytes // empty
         | {type: "heading", level: 3, text: "Entry point \(.address) (file offset \(.offset), \(.size) bytes)"}, hexdump),
        ($r.overlay_bytes // empty
         | {type: "heading", level: 3, text: "Overlay at \(.offset) (first \(.size) bytes)"}, hexdump)
      ]}
     else empty end),
    (if ($r.dynamic | length) > 0 then
      {id: "dynamic", title: "Dynamic section", collapsed: true, blocks: ([
        table([col("tag"; "Tag"), hex("value"; "Value"), col("detail"; "Detail")];
              $r.dynamic | map(.detail |= (. // "")))
      ] + (if ($r.version_definitions | length) > 0 then [
        {type: "heading", level: 3, text: "Version definitions"},
        table([num("index"; "Index"), num("flags"; "Flags"), col("names"; "Names")];
              $r.version_definitions | map(.names |= join(", ")))
      ] else [] end))}
     else empty end),
    (if ($r.libraries | length) > 0 or ($r.version_requirements | length) > 0 or $r.interpreter
        or ($r.rpath | length) > 0 or ($r.runpath | length) > 0 then
      {id: "libraries", title: "Libraries", blocks: ([
        {type: "kv", pairs: [
          {key: "Interpreter", value: ($r.interpreter // "none"), mono: true},
          {key: "SONAME", value: ($r.soname // "none"), mono: true},
          {key: "RPATH", value: ($r.rpath | list), mono: true},
          {key: "RUNPATH", value: ($r.runpath | list), mono: true}
        ]}
      ] + (if ($r.libraries | length) > 0 or ($r.version_requirements | length) > 0 then [
        table([col("library"; "Library"), col("needed"; "DT_NEEDED"), col("versions"; "Required versions")];
              ($r.version_requirements | map({key: .library, value: .versions})) as $vers
              | (($r.libraries + [$vers[].key]) | unique) as $libs
              | [$libs[] as $l
                 | {library: $l,
                    needed: (if ([$r.libraries[] | select(. == $l)] | length) > 0 then "yes" else "no" end),
                    versions: ([$vers[] | select(.key == $l) | .value[]] | join(", "))}])
      ] else [] end))}
     else empty end),
    symbol_section("imported-symbols"; "Imported symbols"; $imports; $imports | length; false),
    symbol_section("exported-symbols"; "Exported symbols"; $exports; $exports | length; ($exports | length) > 100),
    symbol_section("other-dynamic-symbols"; "Other dynamic symbols"; $other_dynamic; $other_dynamic | length; true),
    symbol_section("static-symbols"; "Static symbols (.symtab)"; $r.static_symbols; $r.static_symbols_total; true),
    (if ($r.notes | length) > 0 then
      {id: "notes", title: "Notes", blocks: [
        table([col("name"; "Owner"), col("type"; "Type"), hex("original_type"; "Type value"), num("size"; "Size"),
               mono("decoded"; "Description"), mono("description_hex"; "Raw (hex)")];
              $r.notes | map(.decoded |= (. // "")))
      ]}
     else empty end),
    (if ($r.relocations | length) > 0 then
      {id: "relocations", title: "Relocations", collapsed: true, blocks: [
        {type: "kv", pairs: [{key: "Total", value: "\($r.relocations_total)"}]},
        table([col("purpose"; "Purpose"), col("type"; "Type"), col("encoding"; "Encoding"), num("count"; "Count")];
              $r.relocations)
      ]}
     else empty end),
    ([(["preinit_array", "init_array", "fini_array"][] as $k
       | ($r[$k] // []) as $a | range($a | length) as $i
       | {kind: $k, index: $i, address: $a[$i].address, symbol: ($a[$i].symbol // "")}),
      (["init", "fini"][] as $k
       | $r[$k] // empty | {kind: $k, index: 0, address: .address, symbol: (.symbol // "")})] as $ctors
     | if ($ctors | length) > 0 then
         {id: "init-fini", title: "Initialisers and finalisers", blocks: [
           table([col("kind"; "Kind"), num("index"; "#"), hex("address"; "Address"), col("symbol"; "Symbol")]; $ctors)
         ]}
       else empty end),
    (if $pk.upx_marker or ($pk.upx_sections | length) > 0 then
      ($pk.upx_pack_header // {}) as $ph
      | {id: "packer", title: "Packer", blocks: [
        {type: "kv", pairs: ([
          {key: "Packer", value: ($pk.packer // "unconfirmed")},
          (if $pk.upx_version then {key: "UPX version", value: $pk.upx_version} else empty end),
          (if $pk.upx_info then {key: "Banner", value: $pk.upx_info, mono: true} else empty end),
          {key: "UPX! marker offsets", value: ($pk.upx_marker_offsets | list), mono: true},
          (if ($pk.upx_sections | length) > 0 then {key: "UPX sections", value: ($pk.upx_sections | join(", "))} else empty end),
          (if $ph.offset then
            {key: "Pack header", value: "\($ph.offset): format version \($ph.version), \($ph.format), \($ph.method) level \($ph.level), filter \($ph.filter)", mono: true},
            {key: "Original file size", value: "\($ph.original_file_size) bytes"},
            {key: "Compressed / uncompressed", value: "\($ph.compressed_size) / \($ph.uncompressed_size) bytes"}
           else empty end)
        ])}
      ]}
     else empty end)
  ],
  raw: ($r | del(.segments, .sections, .dynamic, .dynamic_symbols, .static_symbols, .notes, .relocations,
                 .preinit_array, .init_array, .fini_array, .version_requirements, .version_definitions))
}
# The report topic of each section: what it is about.
| .sections |= map(.topic = {
    overview: "summary",
    header: "structure",
    segments: "structure",
    sections: "structure",
    "raw-bytes": "structure",
    dynamic: "structure",
    libraries: "imports",
    "imported-symbols": "imports",
    "exported-symbols": "imports",
    "other-dynamic-symbols": "imports",
    "static-symbols": "imports",
    notes: "structure",
    relocations: "structure",
    "init-fini": "structure",
    packer: "packing"
  }[.id])
