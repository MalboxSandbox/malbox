# Turns capa's JSON result document (`capa --json`) into a malbox report.
# malbox-container-tools fills in `plugin` and `schema_version`.

# A number as "0x…" hex. Integers beyond float precision are converted from
# their exact decimal digits; a non-integer falls back to its decimal text.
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

# A result-document address as text.
def addr:
  if .type == "absolute" then .value | hex
  elif .type == "relative" then "base+" + (.value | hex)
  elif .type == "file" then "file+" + (.value | hex)
  elif .type == "dn_token" then "token " + (.value | hex)
  elif .type == "dn_token_offset" then "token \(.value[0] | hex)+\(.value[1] | hex)"
  elif .type == "process" then "process \(.value.pid)"
  elif .type == "thread" then "process \(.value.process.pid) thread \(.value.tid)"
  elif .type == "call" then "process \(.value.thread.process.pid) thread \(.value.thread.tid) call \(.value.id)"
  elif .type == "no address" then "file"
  else .value | tojson
  end;

# A feature as `type: value`, numbers in hex. The value sits under the type
# name with spaces as underscores (`operand number` -> `operand_number`).
def feature_text:
  .type as $t
  | (.[$t | split(" ") | join("_")]
     | if type == "number" then hex elif . == null then "" else tostring end) as $v
  | ([.captures // {} | keys[]] | join(", ")) as $captured
  | $t
    + (if .index != null then "[\(.index)]" else "" end)
    + (if .access != null then "/\(.access)" else "" end)
    + (if $v == "" then "" else ": " + $v end)
    + (if $captured == "" then "" else " -> " + $captured end)
    + (if .count != null then " (count \(.count))" else "" end)
    + (if (.description // "") == "" then "" else " = " + .description end);

# Features of the successful leaves of a match tree: the evidence for one
# match. A `range` statement counts its child feature.
def leaves:
  select(.success)
  | if .node.type == "feature" then .node.feature + {captures: .captures}
    elif .node.statement.type == "range" then
      .node.statement as $range
      | $range.child + {captures: .captures, count: (
          if $range.max >= 9223372036854775807 then "\($range.min) or more"
          elif $range.min == $range.max then "\($range.min)"
          else "\($range.min)..\($range.max)"
          end)}
    else .children[]? | leaves
    end;

def evidence:
  [leaves | select(.type != "os" and .type != "arch" and .type != "format") | feature_text]
  | unique
  | join("; ");

def attack_text: [.tactic, .technique, .subtechnique] | map(select(. != null and . != "")) | join("::");
def mbc_text: [.objective, .behavior, .method] | map(select(. != null and . != "")) | join("::");
# The rule's scope for the analysis flavor (static or dynamic).
def scope($flavor): .meta.scopes[$flavor] // "";
# Distinct match locations in address order.
def locations: [.matches[] | .[0]] | unique | map(addr) | join(", ");
def maec: [(.meta.maec // {}) | to_entries[] | select(.value != null and .value != "")];

# Capability rules as capa's renderer shows them: no library, subscope or
# malware-classification (MAEC) rules.
def capability: (.meta.lib | not) and (.meta.is_subscope_rule | not) and (maec | length == 0);

def table($columns; $rows): {type: "table", columns: $columns, rows: $rows, sortable: true, searchable: true};
def col($key; $label): {key: $key, label: $label};
def num($key; $label): {key: $key, label: $label, type: "number"};
def typed($key; $label; $type): {key: $key, label: $label, type: $type};
def kv($pairs): {type: "kv", pairs: [$pairs[] | select(.value != null and .value != "")]};

# Namespace tree: one node per namespace segment, capabilities as leaves.
def ns_tree($depth):
  (map(select(.path | length == $depth)) | map(.node))
  + (map(select(.path | length > $depth)) | group_by(.path[$depth])
     | map({label: .[0].path[$depth], children: ns_tree($depth + 1)}));

.meta as $meta
| ($meta.analysis // {}) as $analysis
| ($meta.flavor // "static") as $flavor
| [.rules[] | . + {namespace: (.meta.namespace // "")}] | sort_by([.namespace, .meta.name]) as $all
| [$all[] | select(capability)] as $caps
| [$all[] | select(.meta.lib)] as $lib
| [$all[] | select(maec | length > 0)] as $classification
| [$caps[] | .meta.name as $rule | .meta.attack[]? | {key: .id, rule: $rule, spec: .}]
  | group_by(.key)
  | map({id: .[0].key, tactic: .[0].spec.tactic, technique: .[0].spec.technique,
         subtechnique: (.[0].spec.subtechnique // ""), rules: ([.[].rule] | unique)}) as $attack
| [$caps[] | .meta.name as $rule | .meta.mbc[]? | {key: .id, rule: $rule, spec: .}]
  | group_by(.key)
  | map({id: .[0].key, objective: .[0].spec.objective, behavior: .[0].spec.behavior,
         method: (.[0].spec.method // ""), rules: ([.[].rule] | unique)}) as $mbc
| ($caps | map(.namespace) | map(select(. != "")) | unique) as $namespaces
| {
  summary: "\($caps | length) capabilities in \($namespaces | length) namespaces, \($attack | length) ATT&CK techniques, \($mbc | length) MBC behaviors",
  ttps: [$attack[] | {
    id: .id,
    name: ([.technique, .subtechnique] | map(select(. != "")) | join(": ")),
    evidence: "capa: \(.rules | join(", "))"
  }],
  sections: [
    {
      id: "overview",
      title: "Capability summary",
      blocks: [
        kv([
          {key: "capa version", value: $meta.version},
          {key: "Analysed at", value: $meta.timestamp},
          {key: "Flavor", value: $meta.flavor},
          {key: "Format", value: $analysis.format},
          {key: "Architecture", value: $analysis.arch},
          {key: "OS", value: $analysis.os},
          {key: "Extractor", value: $analysis.extractor},
          {key: "Base address", value: ($analysis.base_address // null | if . == null then null else addr end), mono: true},
          {key: "MD5", value: ($meta.sample // {}).md5, mono: true},
          {key: "SHA-1", value: ($meta.sample // {}).sha1, mono: true},
          {key: "SHA-256", value: ($meta.sample // {}).sha256, mono: true},
          {key: "Capabilities", value: ($caps | length | tostring)},
          {key: "Namespaces", value: ($namespaces | length | tostring)},
          {key: "ATT&CK techniques", value: ($attack | length | tostring)},
          {key: "MBC behaviors", value: ($mbc | length | tostring)},
          {key: "Library rules matched", value: ($lib | length | tostring)},
          {key: "Functions analysed", value: (($analysis.feature_counts // {}).functions // null | if . == null then null else length | tostring end)},
          {key: "Functions with matches", value: (($analysis.layout // {}).functions // null | if . == null then null else length | tostring end)},
          {key: "Library functions recognised", value: ($analysis.library_functions // null | if . == null then null else length | tostring end)},
          {key: "File-scope features", value: (($analysis.feature_counts // {}).file // null | if . == null then null else tostring end)}
        ])
      ]
      + (if ($classification | length) > 0 then [{
          type: "callout",
          level: "warn",
          text: "Malware classification rules matched: \([$classification[] | .meta.name] | join(", "))"
        }] else [] end)
    },
    (if ($caps | length) > 0 then {
      id: "capabilities",
      title: "Capabilities",
      blocks: [table(
        [col("name"; "Capability"), col("namespace"; "Namespace"), col("scope"; "Scope"),
         num("matches"; "Matches"), col("attack"; "ATT&CK"), col("mbc"; "MBC"),
         typed("locations"; "Locations"; "mono"), col("description"; "Description")];
        [$caps[] | {
          name: .meta.name,
          namespace: .namespace,
          scope: scope($flavor),
          matches: (.matches | length),
          attack: ([.meta.attack[]? | "\(attack_text) [\(.id)]"] | join("; ")),
          mbc: ([.meta.mbc[]? | "\(mbc_text) [\(.id)]"] | join("; ")),
          locations: locations,
          description: (.meta.description // "")
        }]
      )]
    } else empty end),
    (if ($caps | length) > 0 then {
      id: "namespaces",
      title: "Capabilities by namespace",
      blocks: [{
        type: "tree",
        style: "plain",
        nodes: ([$caps[] | {
          path: (.namespace | if . == "" then [] else split("/") end),
          node: {
            label: "\(.meta.name) (\(.matches | length) match\(if (.matches | length) == 1 then "" else "es" end))",
            # `technique` renders as an ATT&CK link on the node.
            meta: {scope: scope($flavor), technique: ([.meta.attack[]?.id] | first // null),
                   attack: [.meta.attack[]?.id], mbc: [.meta.mbc[]?.id]}
          }
        }] | ns_tree(0))
      }]
    } else empty end),
    (if ($attack | length) > 0 then {
      id: "attack",
      title: "MITRE ATT&CK",
      blocks: [table(
        [col("tactic"; "Tactic"), col("technique"; "Technique"), col("subtechnique"; "Sub-technique"),
         col("id"; "ID"), col("rules"; "Capabilities")];
        [$attack[] | .rules |= join(", ")] | sort_by([.tactic, .id])
      )]
    } else empty end),
    (if ($mbc | length) > 0 then {
      id: "mbc",
      title: "Malware Behavior Catalog",
      blocks: [table(
        [col("objective"; "Objective"), col("behavior"; "Behavior"), col("method"; "Method"),
         col("id"; "ID"), col("rules"; "Capabilities")];
        [$mbc[] | .rules |= join(", ")] | sort_by([.objective, .id])
      )]
    } else empty end),
    (if ($caps | length) > 0 then {
      id: "matches",
      title: "Matches",
      collapsed: true,
      blocks: [table(
        [col("rule"; "Capability"), col("namespace"; "Namespace"), typed("location"; "Location"; "hex"),
         col("evidence"; "Matched features")];
        [$caps[] | {rule: .meta.name, namespace: .namespace} + (.matches[] | {location: (.[0] | addr), evidence: (.[1] | evidence)})]
      )]
    } else empty end),
    (if ($caps | length) > 0 then {
      id: "rules",
      title: "Rule metadata",
      collapsed: true,
      blocks: [table(
        [col("name"; "Capability"), col("authors"; "Authors"), typed("reference"; "Reference"; "link")];
        # One row per reference, so each is a link of its own.
        [$caps[] | {name: .meta.name, authors: ((.meta.authors // []) | join(", "))} as $rule
         | ((.meta.references // []) | if length == 0 then [""] else . end)[]
         | $rule + {reference: .}]
      )]
    } else empty end),
    (if ($classification | length) > 0 then {
      id: "classification",
      title: "Malware classification",
      blocks: [table(
        [col("rule"; "Rule"), col("field"; "Field"), col("value"; "Value"), typed("locations"; "Locations"; "mono")];
        [$classification[] | .meta.name as $rule | locations as $locations
         | maec[] | {rule: $rule, field: .key, value: (.value | tostring), locations: $locations}]
      )]
    } else empty end),
    (if ($lib | length) > 0 then {
      id: "library-rules",
      title: "Library rules",
      collapsed: true,
      blocks: [table(
        [col("name"; "Rule"), col("namespace"; "Namespace"), col("scope"; "Scope"), num("matches"; "Matches"),
         col("mbc"; "MBC"), typed("locations"; "Locations"; "mono")];
        [$lib[] | {
          name: .meta.name,
          namespace: .namespace,
          scope: scope($flavor),
          matches: (.matches | length),
          mbc: ([.meta.mbc[]? | "\(mbc_text) [\(.id)]"] | join("; ")),
          locations: locations
        }]
      )]
    } else empty end),
    (if ($analysis.library_functions // [] | length) > 0 then {
      id: "library-functions",
      title: "Library functions",
      collapsed: true,
      blocks: [table(
        [typed("address"; "Address"; "hex"), col("name"; "Name")];
        [$analysis.library_functions[] | {address: (.address | addr), name: .name}]
      )]
    } else empty end)
  ],
  raw: ($meta | if .analysis == null then . else del(.analysis.layout, .analysis.feature_counts, .analysis.library_functions) end)
}
# The report topic of each section: what it is about.
| .sections |= map(.topic = {
    overview: "capabilities",
    capabilities: "capabilities",
    namespaces: "capabilities",
    attack: "capabilities",
    mbc: "capabilities",
    matches: "capabilities",
    rules: "capabilities",
    classification: "capabilities",
    "library-rules": "imports",
    "library-functions": "imports"
  }[.id])
