# Turns ExifTool's JSON (`exiftool -json -l -G1:3:4 -a -u -ee ... --System:all`)
# into a malbox report. malbox-container-tools fills in `plugin` and `schema_version`.
#
# Input: a one-element array; every key but `SourceFile` is
# "<family-1 group>:<document>:[CopyN:]<tag>" -> {desc, val, num?}, where the
# document is "Main" or "DocN" (sub-document, e.g. a ZIP member with -ee) and
# CopyN numbers duplicate tags.

# A tag value as display text; binary placeholders shortened.
def text:
  if type == "string" then
    (if startswith("(Binary data ") then rtrimstr(", use -b option to extract)") + ")" else . end)
  elif type == "array" then map(text) | join(", ")
  elif type == "null" then ""
  else tojson
  end;

# Facts shown in the overview, first occurrence wins (main document first).
def facts: [
  "FileType", "FileTypeExtension", "MIMEType", "MIMEEncoding",
  "CPUType", "CPUArchitecture", "CPUByteOrder", "ObjectFileType", "CPUSubtype",
  "MachineType", "PEType", "TimeStamp", "Subsystem", "LinkerVersion",
  "CompanyName", "ProductName", "FileDescription", "OriginalFileName", "InternalName",
  "FileVersion", "ProductVersion", "LegalCopyright",
  "Title", "Subject", "Author", "Creator", "LastModifiedBy", "Company", "Producer",
  "CreatorTool", "Application", "Template", "CreateDate", "ModifyDate",
  "PDFVersion", "PageCount", "Pages", "Encryption", "UserAccess", "Linearized",
  "Make", "Model", "LensModel", "Software", "DateTimeOriginal", "ImageSize", "Megapixels",
  "GPSPosition", "GPSAltitude", "Duration"
];

# ZIP member tags (one row per member document with -ee).
def zipcols: [
  ["ZipFileName", "Name"], ["ZipUncompressedSize", "Size"], ["ZipCompressedSize", "Compressed"],
  ["ZipCompression", "Compression"], ["ZipModifyDate", "Modified"], ["ZipCRC", "CRC"],
  ["ZipBitFlag", "Flags"], ["ZipRequiredVersion", "Version"]
];

(.[0] // {}) as $doc
| [ $doc | to_entries[] | select(.key != "SourceFile")
    | (.key | split(":")) as $k
    | {
        group: $k[0],
        document: (if ($k | length) > 2 then $k[1] else "Main" end),
        copy: (if ($k | length) > 3 then $k[2] else null end),
        tag: $k[-1],
        description: (.value.desc // $k[-1]),
        value: (.value.val | text),
        raw: (if .value | has("num") then .value.num | text else "" end),
        num: (.value.num // .value.val)
      }
  ] as $tags
# serde_json maps come back key-sorted, so order rows explicitly: main document
# first, then by group and tag.
| ($tags | sort_by([.document != "Main", .document, .group, .tag, .copy // ""])) as $ordered
| (zipcols | map(.[0])) as $zipnames
| ($tags | map(select(.group == "ZIP" and (.tag as $t | any($zipnames[]; . == $t))))) as $ziptags
| ($tags | map(select((.group == "ZIP" and (.tag as $t | any($zipnames[]; . == $t))) | not))) as $rest
| ($ziptags | group_by(.document) | map(
    . as $member
    | reduce (zipcols[]) as $c ({document: $member[0].document};
        .[$c[0]] = ([$member[] | select(.tag == $c[0]) | if $c[0] | endswith("Size") then .num else .value end][0]))
  ) | sort_by(.ZipFileName // "")) as $members
| (facts | map(. as $t | [$ordered[] | select(.tag == $t and .group != "ExifTool" and .value != "")][0] // empty)) as $facts
| ($tags | map(select(.group == "ExifTool" and (.tag == "Error" or .tag == "Warning")))) as $problems
| ($tags | map(select(.group == "ExifTool" and .tag == "ExifToolVersion")) | (.[0] // {}).value // "") as $version
| ($tags | map(.group) | unique) as $groups
| ($tags | map(select(.document != "Main") | .document) | unique) as $subdocs
| ($tags | map(select(.tag == "FileType")) | (.[0] // {}).value // "unknown file type") as $type
| ($tags | map(select(.tag == "MIMEType")) | (.[0] // {}).value // "") as $mime
| {
    summary: (
      "\($type)\(if $mime != "" then " (\($mime))" else "" end): \($rest | length) tags in \($groups | length) groups"
      + (if ($members | length) > 0 then ", \($members | length) archive members" else "" end)
      + (if ($subdocs | length) > 0 and ($members | length) == 0 then ", \($subdocs | length) sub-documents" else "" end)
      + ([$problems[] | select(.tag == "Error") | ", error: \(.value)"] | join(""))
      + (($problems | map(select(.tag == "Warning")) | length) as $w | if $w > 0 then ", \($w) warnings" else "" end)
    ),
    indicators: (
      # The PE version resource's original name is the file name it was built as.
      [ $tags[] | select(.group == "EXE" and .tag == "OriginalFileName" and .value != "")
        | {kind: "file.name", value: .value, context: "EXE:OriginalFileName (version resource)"} ]
      | unique_by([.kind, .value])
    ),
    sections: [
      {
        id: "overview",
        title: "Metadata summary",
        blocks: (
          # intent: note callouts, never signals.
          [ $problems[] | {type: "callout", level: "note", text: "ExifTool \(.tag | ascii_downcase): \(.value)"} ]
          + [
              {
                type: "kv",
                pairs: (
                  [ $facts[] | {key: .description, value: .value} ]
                  + [
                      {key: "Tags", value: ($rest | length | tostring)},
                      {key: "Groups", value: ($groups | join(", "))}
                    ]
                  + (if ($subdocs | length) > 0 then [{key: "Sub-documents", value: ($subdocs | length | tostring)}] else [] end)
                  + [{key: "ExifTool version", value: $version}]
                )
              }
            ]
        )
      },
      (if ($rest | length) > 0 then {
        id: "tags",
        title: "Metadata",
        blocks: [
          {
            type: "table",
            columns: [
              {key: "group", label: "Group"},
              {key: "tag", label: "Tag"},
              {key: "description", label: "Description"},
              {key: "value", label: "Value"},
              {key: "raw", label: "Raw value"},
              {key: "document", label: "Document"}
            ],
            rows: [ $ordered[] | select((.group == "ZIP" and (.tag as $t | any($zipnames[]; . == $t))) | not)
              | {group: (.group + (if .copy then " (\(.copy))" else "" end)), tag, description, value, raw, document} ],
            sortable: true,
            searchable: true
          }
        ]
      } else empty end),
      (if ($members | length) > 0 then {
        id: "archive-members",
        title: "Archive members",
        collapsed: true,
        blocks: [
          {
            type: "table",
            columns: (
              [ zipcols[] | {key: .[0], label: .[1]}
                + (if .[0] | endswith("Size") then {type: "number"} elif .[0] == "ZipCRC" then {type: "hex"} else {} end) ]
              + [{key: "document", label: "Document"}]
            ),
            rows: $members,
            sortable: true,
            searchable: true
          }
        ]
      } else empty end)
    ],
    raw: {
      exiftool_version: $version,
      file_type: $type,
      mime_type: $mime,
      tags: ($tags | length),
      groups: $groups,
      sub_documents: ($subdocs | length)
    }
  }
# The report topic of each section: what it is about.
| .sections |= map(.topic = {
    overview: "metadata",
    tags: "metadata",
    "archive-members": "embedded"
  }[.id])
