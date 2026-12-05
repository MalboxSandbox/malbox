# Turns the YARA scan document (`yara-scan <rules-dir> <sample>` output, see
# images/yara/yara-scan.py) into a malbox report.
# malbox-container-tools fills in `plugin` and `schema_version`.
#
# Verdict (signature-base convention: rule meta `score` 0-100, >= 75 means a
# malicious finding, lower scores are suspicious/hunting rules):
#   - no matching rule                    -> no verdict
#   - highest matched `score` >= 75       -> malicious,  score = that score, confidence medium
#   - highest matched `score` < 75        -> suspicious, score = that score, confidence medium
#   - matches but none carries a `score`  -> suspicious, confidence low
# Labels: malware families named by the matched rules' `malware_family`,
# `family` or `malware` meta.

def meta($key): [.metadata[] | select(.key == $key) | .value] | first // null;
def text: if . == null then "" elif type == "string" then . else tojson end;
def family: meta("malware_family") // meta("family") // meta("malware");
def skipped: .status != "compiled";
def diag: "\(.code) \(.title)\(if .line != null then " (line \(.line):\(.column))" else "" end)";

.ruleset as $rs
| .matches as $matches
| [$rs.files[] | select(skipped)] as $skipped
| [$matches[] | .score | select(. != null)] as $scores
| (if ($scores | length) > 0 then $scores | max else null end) as $max
| [$matches[] | family | select(. != null) | text] as $families
| [$matches[].patterns[] | select(.count > (.matches | length))] as $truncated
| {
  summary: (
    (if ($matches | length) > 0
     then "\($matches | length) YARA \(if ($matches | length) == 1 then "rule" else "rules" end) matched\(if $max != null then " (max score \($max))" else "" end)"
     else "No YARA rule matches" end)
    + ", \($rs.rules) rules from \($rs.files_total) files"
    + (if ($skipped | length) > 0 then ", \($skipped | length) rule files skipped" else "" end)
  ),
  verdict: (
    if ($matches | length) == 0 then null
    elif $max == null then {classification: "suspicious", confidence: "low"}
    else {
      classification: (if $max >= 75 then "malicious" else "suspicious" end),
      score: ([[$max, 100] | min, 0] | max),
      confidence: "medium"
    } end
    | if . != null and ($families | length) > 0 then .labels = ($families | unique) else . end
  ),
  indicators: (
    [
      ($matches[] | {
        kind: "detection.yara_rule",
        value: .identifier,
        context: ([.namespace, (meta("description") | text)] | map(select(. != "")) | join(": "))
      }),
      ($matches[] | family as $f | select($f != null) | {
        kind: "attribution.family",
        value: ($f | text),
        context: "YARA rule \(.identifier) (\(.namespace))"
      })
    ] | unique_by([.kind, .value])
  ),
  sections: [
    {
      id: "overview",
      title: "YARA scan",
      blocks: [
        {
          type: "kv",
          pairs: [
            {key: "Matches", value: "\($matches | length)"},
            (if $max != null then {key: "Highest score", value: "\($max)"} else empty end),
            {key: "Rules loaded", value: "\($rs.rules)"},
            {key: "Rule files", value: "\($rs.files_total)"},
            {key: "Rule files compiled", value: "\($rs.files_compiled)"},
            {key: "Rule files partially compiled", value: "\($rs.files_partial)"},
            {key: "Rule files failed", value: "\($rs.files_failed)"},
            {key: "Compiler warnings", value: "\($rs.warnings)"},
            {key: "Modules used", value: ($rs.modules | join(", "))},
            {key: "Rule set", value: $rs.root, mono: true},
            {key: "yara-x", value: .yara_x_version},
            {key: "Sample size", value: "\(.sample.size) bytes"},
            {key: "External filename", value: .externals.filename, mono: true},
            {key: "External extension", value: .externals.extension, mono: true},
            {key: "External filetype", value: .externals.filetype},
            {key: "Compile time", value: "\(.timing.compile_secs) s"},
            {key: "Scan time", value: "\(.timing.scan_secs) s"}
          ]
        },
        # Callouts are findings the UI lists as signals; each match's level
        # follows the verdict rule (score >= 75: error = malicious, otherwise
        # warn = suspicious). Rule-set problems and truncation are notes.
        ($matches | sort_by(-(.score // 0))[] | {
          type: "callout",
          level: (if (.score // 0) >= 75 then "error" else "warn" end),
          text: ("YARA rule \(.identifier)"
                 + (if .score != null then " (score \(.score))" else "" end)
                 + (meta("description") | text | if . != "" then ": " + . else "" end))
        }),
        (if ($skipped | length) > 0 then {
          type: "callout", level: "note",
          text: "\($skipped | length) rule files did not compile cleanly and lost rules (\($rs.files_failed) failed, \($rs.files_partial) partially compiled): \([$skipped[] | .path] | join(", "))."
        } else empty end),
        (if ($truncated | length) > 0 then {
          type: "callout", level: "note",
          text: "\($truncated | length) patterns matched more than \(.limits.max_match_details) times; only the first \(.limits.max_match_details) matches of each are detailed (counting stops at \(.limits.max_matches_per_pattern))."
        } else empty end)
      ]
    },
    (if ($matches | length) > 0 then {
      id: "matches",
      title: "Matches",
      blocks: [
        {
          type: "table",
          columns: [
            {key: "rule", label: "Rule"},
            {key: "namespace", label: "Namespace"},
            {key: "tags", label: "Tags"},
            {key: "score", label: "Score", type: "number"},
            {key: "description", label: "Description"},
            {key: "author", label: "Author"},
            {key: "date", label: "Modified / date"},
            {key: "reference", label: "Reference", type: "link"},
            {key: "patterns", label: "Patterns hit", type: "number"},
            {key: "hits", label: "Pattern matches", type: "number"}
          ],
          rows: [$matches[] | {
            rule: .identifier,
            namespace: .namespace,
            tags: (.tags | join(", ")),
            score: .score,
            description: (meta("description") | text),
            author: (meta("author") | text),
            date: ((meta("modified") // meta("date")) | text),
            reference: (meta("reference") | text),
            patterns: ([.patterns[] | select(.count > 0)] | length),
            hits: ([.patterns[].count] | add // 0)
          }],
          sortable: true,
          searchable: true
        }
      ]
    } else empty end),
    (if ([$matches[].patterns[]] | length) > 0 then {
      id: "match-details",
      title: "Match details",
      blocks: [
        {
          type: "table",
          columns: [
            {key: "rule", label: "Rule"},
            {key: "pattern", label: "Pattern"},
            {key: "count", label: "Matches", type: "number"},
            {key: "capped", label: "Count capped", type: "bool"}
          ],
          rows: [$matches[] | .identifier as $rule | .patterns[] | {
            rule: $rule, pattern: .identifier, count: .count, capped: .count_capped
          }],
          sortable: true,
          searchable: true
        },
        (if ([$matches[].patterns[].matches[]] | length) > 0 then {
          type: "table",
          columns: [
            {key: "rule", label: "Rule"},
            {key: "pattern", label: "Pattern"},
            {key: "offset", label: "Offset", type: "hex"},
            {key: "length", label: "Length", type: "number"},
            {key: "xor_key", label: "XOR key", type: "hex"},
            {key: "preview", label: "Data (XOR-decoded)"},
            {key: "encoding", label: "Encoding"},
            {key: "data_hex", label: "Data (hex)", type: "mono"}
          ],
          rows: [$matches[] | .identifier as $rule | .patterns[] | .identifier as $pattern | .matches[] | {
            rule: $rule,
            pattern: $pattern,
            offset: .offset_hex,
            length: .length,
            xor_key: (.xor_key_hex // ""),
            preview: (.preview + (if .data_truncated then "…" else "" end)),
            encoding: .preview_encoding,
            data_hex: (.data_hex + (if .data_truncated then "…" else "" end))
          }],
          sortable: true,
          searchable: true
        } else empty end)
      ]
    } else empty end),
    (if ([$matches[].metadata[]] | length) > 0 then {
      id: "metadata",
      title: "Rule metadata",
      collapsed: true,
      blocks: [
        {
          type: "table",
          columns: [
            {key: "rule", label: "Rule"},
            {key: "key", label: "Key"},
            {key: "value", label: "Value"}
          ],
          rows: [$matches[] | .identifier as $rule | .metadata[] | {rule: $rule, key: .key, value: (.value | text)}],
          sortable: true,
          searchable: true
        }
      ]
    } else empty end),
    (if ($skipped | length) > 0 then {
      id: "skipped-rule-files",
      title: "Skipped rule files",
      collapsed: true,
      blocks: [
        {
          type: "table",
          columns: [
            {key: "file", label: "Rule file"},
            {key: "status", label: "Status"},
            {key: "rules", label: "Rules loaded", type: "number"},
            {key: "errors", label: "Errors"}
          ],
          rows: [$skipped[] | {
            file: .path, status: .status, rules: .rules, errors: ([.errors[] | diag] | join("; "))
          }],
          sortable: true,
          searchable: true
        },
        {
          type: "code",
          language: "text",
          text: ([$skipped[] | .errors[] | .message] | join("\n\n"))
        }
      ]
    } else empty end),
    (if $rs.warnings > 0 then {
      id: "compiler-warnings",
      title: "Compiler warnings",
      collapsed: true,
      blocks: [
        {
          type: "table",
          columns: [
            {key: "file", label: "Rule file"},
            {key: "line", label: "Line", type: "number"},
            {key: "code", label: "Code"},
            {key: "title", label: "Warning"}
          ],
          rows: [$rs.files[] | .path as $file | .warnings[] | {
            file: $file, line: .line, code: .code, title: .title
          }],
          sortable: true,
          searchable: true
        }
      ]
    } else empty end)
  ],
  raw: (del(.matches) | .ruleset |= del(.files))
}
| if .verdict == null then del(.verdict) else . end
# The report topic of each section: what it is about.
| .sections |= map(.topic = {
    overview: "detections",
    matches: "detections",
    "match-details": "detections",
    metadata: "detections",
    "skipped-rule-files": "diagnostics",
    "compiler-warnings": "diagnostics"
  }[.id])
