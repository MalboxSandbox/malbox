# Turns capa's JSON result document (`capa --json`) into a malbox report.
# malbox-container-tools fills in `plugin` and `schema_version`.
{
  summary: "\(.rules | length) capabilities",
  ttps: ([.rules[] | .meta.attack[]? | {id: .id, name: .technique}] | unique_by(.id)),
  sections: [
    {
      id: "capabilities",
      title: "Capabilities",
      blocks: [
        {
          type: "table",
          columns: [
            {key: "name", label: "Capability"},
            {key: "namespace", label: "Namespace"}
          ],
          rows: [.rules[] | {name: .meta.name, namespace: (.meta.namespace // "")}],
          sortable: true,
          searchable: true
        }
      ]
    }
  ],
  raw: .meta
}
