# Turns FLOSS's JSON result document (`floss -j -q <sample>`) into a malbox report.
# malbox-container-tools fills in `plugin` and `schema_version`.
#
# No verdict: FLOSS extracts strings, it does not judge them.
#
# Indicators are regex matches over every extracted string, deobfuscated strings first
# (decoded, stack, tight, language, static) so the deduplicated indicator keeps the most
# telling context:
# - network.url: http/https/ftp URLs; network.domain only from URL hosts that are names.
# - network.ipv4: dotted quads with octets 0-255 and no leading zeros, skipping
#   0.x/127.x/224+ addresses and anything that reads as a version number: the string
#   mentions "version"/"ver", the quad follows a "v", or it is part of a longer dotted
#   number run (1.2.3.4.5). A bare "6.1.0.0" in a static string is still reported; there is
#   no reliable way to tell it from an address without more context.
# - network.email, host.registry_key (HKEY_*/HK?? roots and SOFTWARE\/SYSTEM\ paths),
#   host.file_path (drive-letter, UNC and %ENV% paths).

# A number as "0x…" hex (jaq has no hex builtin and `/` always yields floats,
# so naive recursion loses precision above 2^53).
def hex:
  def digit: "0123456789abcdef"[.:. + 1];
  def divmod16:
    reduce .[] as $d ({q: [], r: 0}; (.r * 10 + $d) as $n | {q: (.q + [$n / 16 | floor]), r: ($n % 16)})
    | [(.q | until(length == 1 or .[0] != 0; .[1:])), .r];
  def small: if . < 16 then floor | digit else ((. / 16 | floor) | small) + (. % 16 | floor | digit) end;
  if . < 0 then "-" + (-. | hex)
  elif . < 9007199254740992 then if . == floor then "0x" + small else tostring end
  elif tostring | test("^[0-9]+$") then
    [[tostring | explode[] - 48], ""]
    | until(.[0] == [0]; (.[0] | divmod16) as $qr | [$qr[0], ($qr[1] | digit) + .[1]])
    | "0x" + .[1]
  else tostring
  end;

# Seconds, two decimals.
def secs: "\((. * 100 | round) / 100) s";

def trim_tail: sub("[\\s.,;:)\\]}'\"]+$"; "");

def valid_ipv4:
  if test("(^|\\.)0[0-9]") then false
  else (split(".") | map(tonumber)) as $o
    | ($o | all(. <= 255)) and $o[0] != 0 and $o[0] != 127 and $o[0] < 224
  end;

# URLs in static strings often run into the following DER bytes of a certificate
# ("http://ocsp.sectigo.com0", ".../Root.crl0"): drop digits glued to a host's alphabetic
# TLD and a "0"+byte tail glued to a file extension.
def clean_url:
  sub("^(?<h>[A-Za-z]+://(?:[^@/]*@)?(?:[^/:?#.@]+\\.)+[A-Za-z]{2,})[0-9]+(?<r>$|[/:?#].*)"; "\(.h)\(.r)")
  | sub("(?<e>\\.[A-Za-z][A-Za-z0-9]{1,3})0.?$"; "\(.e)");

# Indicators found in one string; $ctx says where it came from.
# SSH algorithm/extension names use the e-mail syntax (RFC 4251 "name@domain"); the
# common ones (@openssh.com, @libssh.org, @ssh.com) are not reported as e-mail addresses.
# Cheap `contains` checks skip the regexes on the (mostly plain) bulk of static strings.
def indicators_in($ctx):
  (
      ( select(contains("://"))
        | [scan("(?i)\\b(?:https?|ftp)://[^\\s\"'<>{}|\\\\^`]+")] | map(trim_tail | clean_url) | .[]
        | ( {kind: "network.url", value: .},
            ( capture("^[A-Za-z]+://(?:[^@/]*@)?(?<host>[^/:?#]+)").host | ascii_downcase
              | select(test("^(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\\.)+[a-z][a-z0-9-]*[a-z0-9]$"))
              | {kind: "network.domain", value: .} ) ) ),
      ( if (contains(".") | not) or test("(?i)version|\\bver\\b") then empty
        else
          match("(?:^|[^0-9.vV])((?:[0-9]{1,3}\\.){3}[0-9]{1,3})(?:$|[^0-9.]|\\.(?:$|[^0-9]))"; "g")
          | .captures[0].string | select(valid_ipv4) | {kind: "network.ipv4", value: .}
        end ),
      ( select(contains("@"))
        | scan("[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\\.[A-Za-z0-9-]+)*\\.[A-Za-z]{2,}")
        | select(test("(?i)@(?:openssh\\.com|libssh\\.org|ssh\\.com)$") | not)
        | {kind: "network.email", value: .} ),
      ( select(contains("\\"))
        | ( ( scan("(?i)\\b(?:HKEY_(?:LOCAL_MACHINE|CURRENT_USER|CLASSES_ROOT|USERS|CURRENT_CONFIG)|HKLM|HKCU|HKCR|HKU)(?:\\\\[^\\\\\"\\r\\n\\t]+)+|\\b(?:SOFTWARE|SYSTEM)(?:\\\\[^\\\\\"\\r\\n\\t%]+)+")
              | trim_tail | {kind: "host.registry_key", value: .} ),
            ( scan("(?i)(?:\\b[a-z]:|\\\\\\\\[a-z0-9._$-]+|%[a-z_][a-z0-9_()]{2,}%)\\\\[^\\\\/:*?\"<>|\\r\\n\\t]+(?:\\\\[^\\\\/:*?\"<>|\\r\\n\\t]*)*")
              | trim_tail | select(length > 3) | {kind: "host.file_path", value: .} ) ) )
    )
  | . + {context: $ctx};

.metadata as $m
| .analysis as $a
| .analysis.functions as $f
| .strings as $s
| ($s.decoded_strings | map({
    string, encoding, address: (.address | hex), address_type,
    decoded_at: (.decoded_at | hex), decoding_routine: (.decoding_routine | hex)
  })) as $decoded
| def stackrows: map({
    function: (.function | hex), string, encoding,
    program_counter: (.program_counter | hex), stack_pointer: (.stack_pointer | hex),
    original_stack_pointer: (.original_stack_pointer | hex),
    offset: (.offset | hex), frame_offset: (.frame_offset | hex)
  });
  ($s.stack_strings | stackrows) as $stack
| ($s.tight_strings | stackrows) as $tight
| def staticrows: map({string, offset: (.offset | hex), encoding});
  ($s.static_strings | staticrows) as $static
| ($s.language_strings | staticrows) as $lang
| (($s.language_strings_missed // []) | staticrows) as $missed
| ($f.decoding_function_scores | to_entries | map(
    (.key | tonumber) as $fva
    | {
        address: ($fva | hex),
        score: .value.score,
        xrefs_to: .value.xrefs_to,
        decoded_strings: ([$s.decoded_strings[] | select(.decoding_routine == $fva)] | length)
      }
  ) | sort_by(-.score)) as $routines
| ($m.language // "") as $language
| ($a.enable_stack_strings or $a.enable_tight_strings or $a.enable_decoded_strings) as $deob
| def table($cols; $rows): {type: "table", columns: $cols, rows: $rows, sortable: true, searchable: true};
  def col($k; $l): {key: $k, label: $l};
  def num($k; $l): {key: $k, label: $l, type: "number"};
  def hexcol($k; $l): {key: $k, label: $l, type: "hex"};
  # $collapsed starts bulky listings (static and language strings) closed.
  def strsection($id; $title; $cols; $rows; $collapsed):
    if ($rows | length) > 0 then {id: $id, title: $title, collapsed: $collapsed, blocks: [table($cols; $rows)]} else empty end;
  def strsection($id; $title; $cols; $rows): strsection($id; $title; $cols; $rows; false);
  def stackcols: [
    hexcol("function"; "Function"), col("string"; "String"), col("encoding"; "Encoding"),
    hexcol("program_counter"; "Program counter"), hexcol("stack_pointer"; "Stack pointer"),
    hexcol("original_stack_pointer"; "Original stack pointer"), hexcol("offset"; "Stack offset"),
    hexcol("frame_offset"; "Frame offset")
  ];
  def staticcols: [col("string"; "String"), hexcol("offset"; "File offset"), col("encoding"; "Encoding")];
  def enabled($b): if $b then "enabled" else "disabled" end;
([
   ($decoded[] | . as $r | .string
     | indicators_in("decoded string at \($r.address) (routine \($r.decoding_routine), called at \($r.decoded_at))")),
   ($stack[] | . as $r | .string
     | indicators_in("stack string in function \($r.function) at \($r.program_counter)")),
   ($tight[] | . as $r | .string
     | indicators_in("tight string in function \($r.function) at \($r.program_counter)")),
   ($lang[] | . as $r | .string | indicators_in("\($language) string at offset \($r.offset)")),
   ($static[] | . as $r | .string | indicators_in("static string at offset \($r.offset)"))
 ] | unique_by([.kind, .value])) as $indicators
| {
  summary: (
    "\($decoded | length) decoded, \($stack | length) stack, \($tight | length) tight, \($static | length) static"
    + (if ($lang | length) > 0 then ", \($lang | length) \($language)" else "" end)
    + " strings; \($indicators | length) indicators"
  ),
  indicators: $indicators,
  sections: [
    {
      id: "overview",
      title: "String extraction",
      blocks: [
        {type: "kv", pairs: ([
          {key: "FLOSS version", value: $m.version},
          {key: "Language", value: (
            if $language == "" or $language == "unknown" then "unknown"
            elif ($m.language_version // "") | test("^(?:|unknown|version unknown)$") | not then "\($language) (\($m.language_version))"
            else $language end)},
          (if ($m.language_selected // "") != "" then {key: "Language selected", value: $m.language_selected} else empty end),
          {key: "Minimum string length", value: "\($m.min_length)"},
          (if $m.imagebase != 0 then {key: "Image base", value: ($m.imagebase | hex), mono: true} else empty end),
          {key: "Static strings", value: "\($static | length) (\(enabled($a.enable_static_strings)))"},
          {key: "Stack strings", value: "\($stack | length) (\(enabled($a.enable_stack_strings)))"},
          {key: "Tight strings", value: "\($tight | length) (\(enabled($a.enable_tight_strings)))"},
          {key: "Decoded strings", value: "\($decoded | length) (\(enabled($a.enable_decoded_strings)))"},
          (if ($lang | length) > 0 then {key: "Language strings", value: "\($lang | length)"} else empty end),
          (if ($missed | length) > 0 then {key: "Language strings missed", value: "\($missed | length)"} else empty end),
          (if $deob then
            {key: "Functions discovered", value: "\($f.discovered)"},
            {key: "Library functions", value: "\($f.library)"},
            {key: "Functions analysed for stack strings", value: "\($f.analyzed_stack_strings)"},
            {key: "Functions analysed for tight strings", value: "\($f.analyzed_tight_strings)"},
            {key: "Functions analysed for decoded strings", value: "\($f.analyzed_decoded_strings)"}
          else empty end),
          {key: "Runtime total", value: ($m.runtime.total | secs)},
          ( ["vivisect", "find_features", "static_strings", "language_strings", "stack_strings", "tight_strings", "decoded_strings"][]
            as $k | select(($m.runtime[$k] // 0) > 0)
            | {key: "Runtime \($k | gsub("_"; " "))", value: ($m.runtime[$k] | secs)}),
          {key: "Started", value: ($m.runtime.start_date | tostring)}
        ])},
        (if $deob | not then
          {type: "callout", level: "note", text: (
            if $language == "dotnet" then "FLOSS does not deobfuscate .NET binaries: only static strings were extracted."
            elif $language == "go" or $language == "rust" then "FLOSS skips deobfuscation of \($language) binaries by default: only static and \($language) strings were extracted."
            else "String deobfuscation was disabled (FLOSS only deobfuscates files up to 16 MiB): only static strings were extracted." end)}
        else empty end)
      ]
    },
    strsection("decoded-strings"; "Decoded strings"; [
      col("string"; "String"), col("encoding"; "Encoding"), hexcol("address"; "Address"),
      col("address_type"; "Address type"), hexcol("decoded_at"; "Decoded at"), hexcol("decoding_routine"; "Decoding routine")
    ]; $decoded),
    strsection("stack-strings"; "Stack strings"; stackcols; $stack),
    strsection("tight-strings"; "Tight strings"; stackcols; $tight),
    strsection("decoding-routines"; "Decoding routines"; [
      hexcol("address"; "Address"), num("score"; "Score"), num("xrefs_to"; "Xrefs to"),
      num("decoded_strings"; "Decoded strings")
    ]; $routines),
    strsection("language-strings"; "\($language | ascii_upcase[:1] + .[1:]) strings"; staticcols; $lang; true),
    strsection("language-strings-missed"; "\($language | ascii_upcase[:1] + .[1:]) strings missed"; staticcols; $missed; true),
    strsection("static-strings"; "Static strings"; staticcols; $static; true)
  ],
  raw: {metadata: $m, analysis: ($a | .functions |= del(.decoding_function_scores))}
}
# The report topic of each section: what it is about.
| .sections |= map(.topic = {
    overview: "strings",
    "decoded-strings": "strings",
    "stack-strings": "strings",
    "tight-strings": "strings",
    "decoding-routines": "strings",
    "language-strings": "strings",
    "language-strings-missed": "strings",
    "static-strings": "strings"
  }[.id])
