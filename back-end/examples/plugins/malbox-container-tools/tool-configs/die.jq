# Turns the die-scan wrapper's JSON (Detect It Easy `diec`: deep + heuristic +
# recursive scan with messages, entropy, file info and format check) into a
# malbox report. malbox-container-tools fills in `plugin` and `schema_version`.
#
# scan.detects[] are file parts {filetype, parentfilepart, offset, size, values};
# values[] are detections {type, name, version, info, string} or nested parts
# (overlay, resources, archive members) of the same shape. A type starting
# with "~" (string "(Heur) ...") comes from a heuristic, not a signature.
# No verdict: packers and protectors are common in clean software.

# A number as "0x…" hex (jaq has no hex builtin and `/` always yields floats,
# so naive recursion loses precision above 2^53). Integers beyond float
# precision are converted from their exact decimal digits; a non-integer
# falls back to its decimal text.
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

# DIE emits offsets and sizes as decimal strings.
def num: if type == "string" and test("^[0-9]+$") then tonumber elif type == "number" then . else null end;

# Detections of a part and its nested parts, one row each.
def detections($parents):
  . as $p
  | ($p.values // [])[]
  | if has("values") then detections($parents + [$p.filetype])
    else
      select((.type == "Unknown" and .name == "Unknown") | not)
      | {
          type: (.type // "" | ltrimstr("~")),
          name: (.name // ""),
          version: (.version // ""),
          info: (.info // ""),
          heuristic: ((.type // "" | startswith("~")) or (.string // "" | startswith("(Heur)"))),
          string: (.string // ""),
          filetype: ($p.filetype // ""),
          part: ($p.parentfilepart // ""),
          parents: ($parents | join(" › ")),
          offset: ($p.offset | num | if . then hex else "" end),
          size: ($p.size | num)
        }
    end;

# Packing/protection types; DIE spells some types inconsistently.
def packing: .type | ascii_downcase | test("pack|protect|crypt|obfusc|joiner");
def installer: .type | ascii_downcase | test("install|sfx");
def title: "\(.name)\(if .version != "" then " \(.version)" else "" end)";

# Scan progress lines carry no findings.
def finding: (.source == "HEUR/About" or (.source == "HEUR" and (.text | test("^(Scanning|Scan completed|Checking)")))) | not;

((.scan // {}).detects // []) as $parts
| ([$parts[] | detections([])]) as $rows
| ($rows | map(select(packing))) as $packing
| ($packing | map(select(.heuristic | not))) as $signed
| ($packing | map(select(.heuristic))) as $heur
| ($rows | map(select(installer))) as $installers
| (.info // {}) as $info
| ([.messages[]? | select(finding)]) as $messages
| (.format_check // []) as $checks
| (.entropy // {}) as $ent
| ($ent.records // []) as $regions
| ($info["File type"] // ([$parts[].filetype] | .[0] // "unknown")) as $type
| {
    summary: (
      "\($type)"
      + (if $info.Architecture then " (\([$info.Architecture, $info.Mode] | map(select(. != null)) | join(", ")))" else "" end)
      + ": \($rows | length) detections"
      + (if ($signed | length) > 0 then "; packed/protected: \($signed | map("\(title) (\(.type))") | unique | join(", "))" else "" end)
      + (if ($heur | length) > 0 then "; heuristic: \($heur | map("\(.name) \(.type)") | unique | join(", "))" else "" end)
      + (if ($installers | length) > 0 then "; installer: \($installers | map(title) | unique | join(", "))" else "" end)
      + (if $ent.total then "; entropy \($ent.total * 100 | round / 100)\(if $ent.status then " (\($ent.status))" else "" end)" else "" end)
    ),
    indicators: (
      # Signature-based packer/protector/cryptor hits only; heuristics are too noisy.
      [ $signed[] | {kind: "detection.signature", value: "\(.type): \(.name)", context: "Detect It Easy: \(.string)"} ]
      | unique_by([.kind, .value])
    ),
    sections: [
      {
        id: "overview",
        title: "File identification",
        blocks: (
          # Callouts are findings: the UI lists them as the analysis's signals
          # (warn = suspicious, info = notable). Packers alone are common in
          # benign software, so signature hits are notable, heuristic ones are
          # left to the detections table; scan problems are notes.
          [ $signed[] | {type: "callout", level: "info", text: .string} ]
          + [ (.warnings // [])[] | {type: "callout", level: "note", text: .} ]
          + [
              {
                type: "kv",
                pairs: (
                  [ ["File type", "File type"], ["String", "Format"], ["Architecture", "Architecture"],
                    ["Mode", "Mode"], ["Endianness", "Endianness"], ["Type", "Type"],
                    ["Operation system", "Operating system"], ["Version", "Version"], ["Info", "Info"],
                    ["MIME", "MIME type"], ["Extension", "Extension"], ["Size", "Size"] ]
                  | map(. as $kl | $info[$kl[0]] // empty | {key: $kl[1], value: tostring})
                )
                + (if $ent.total then [{key: "Entropy", value: "\($ent.total * 10000 | round / 10000)\(if $ent.status then " (\($ent.status))" else "" end)"}] else [] end)
                + [ {key: "Detections", value: ($rows | length | tostring)},
                    {key: "Packers/protectors", value: (if ($packing | length) > 0 then $packing | map(title + (if .heuristic then " (heuristic)" else "" end)) | unique | join(", ") else "none" end)} ]
                + (if .version then [{key: "DIE version", value: .version}] else [] end)
              }
            ]
        )
      },
      (if ($rows | length) > 0 then {
        id: "detections",
        title: "Detections",
        blocks: [
          {
            type: "table",
            columns: [
              {key: "type", label: "Type"},
              {key: "name", label: "Name"},
              {key: "version", label: "Version"},
              {key: "info", label: "Info"},
              {key: "heuristic", label: "Heuristic", type: "bool"},
              {key: "filetype", label: "File type"},
              {key: "part", label: "Part"},
              {key: "parents", label: "Inside"},
              {key: "offset", label: "Offset", type: "hex"},
              {key: "size", label: "Size", type: "number"}
            ],
            rows: [ $rows[] | del(.string) ],
            sortable: true,
            searchable: true
          }
        ]
      } else empty end),
      (if ($regions | length) > 0 then {
        id: "entropy",
        title: "Entropy",
        blocks: [
          {
            type: "table",
            columns: [
              {key: "name", label: "Region"},
              {key: "offset", label: "Offset", type: "hex"},
              {key: "size", label: "Size", type: "number"},
              {key: "entropy", label: "Entropy", type: "number"},
              {key: "status", label: "Status"}
            ],
            rows: [ $regions[] | {name, offset: (.offset | num | if . then hex else "" end), size: (.size | num), entropy: (.entropy * 10000 | round / 10000), status: (.status // "")} ],
            sortable: true,
            searchable: true
          }
        ]
      } else empty end),
      (if ($messages | length) > 0 then {
        id: "heuristics",
        title: "Heuristic messages",
        blocks: [
          {
            type: "table",
            columns: [
              {key: "source", label: "Source"},
              {key: "level", label: "Level"},
              {key: "text", label: "Message"}
            ],
            rows: [ $messages[] | {source, level, text} ],
            sortable: true,
            searchable: true
          }
        ]
      } else empty end),
      (if ($checks | length) > 0 then {
        id: "format-check",
        title: "Format check",
        blocks: [
          {
            type: "table",
            columns: [
              {key: "level", label: "Level"},
              {key: "code", label: "Code"},
              {key: "text", label: "Finding"}
            ],
            rows: [ $checks[] | {level, code, text} ],
            sortable: true,
            searchable: true
          }
        ]
      } else empty end)
    ],
    raw: {version, info: ($info | del(.["File name"])), entropy_total: $ent.total, entropy_status: $ent.status}
  }
# The report topic of each section: what it is about.
| .sections |= map(.topic = {
    overview: "detections",
    detections: "detections",
    entropy: "packing",
    heuristics: "detections",
    "format-check": "diagnostics"
  }[.id])
