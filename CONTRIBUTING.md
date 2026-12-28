# Contributing

## Issues and safe reports

Use the bug report, feature request, or documentation issue form for public reports.
Search existing issues first, select the closest component, and include a focused
description and a reproducible example where applicable. The blank issue option
is for maintainer tracking that does not fit a form.

Do not post malware binaries, secrets, or sensitive logs in issues, pull requests,
screenshots, or attachments. Use SHA-256 sample identifiers and sanitized
reproduction steps instead. Report vulnerabilities privately through
[GitHub security advisories](https://github.com/MalboxSandbox/malbox/security/advisories/new),
not a public issue. See [SECURITY.md](SECURITY.md) for security reporting guidance.

## Pull requests

Use a [Conventional Commit](https://www.conventionalcommits.org/en/v1.0.0/) PR
title, such as `fix(api): handle missing analysis results` or
`docs: clarify deployment configuration`, consistent with our commit convention.
Explain why the change is needed, what it changes, and link related issues.
Use `Fixes #123` only if merging the PR should close that issue; otherwise use
`Related to #123`.

Record verification commands and their results, including checks you could not
run and why. Describe user-visible changes and API, configuration, schema, or
plugin compatibility impacts, with migration instructions when needed. Include
sanitized before/after screenshots for UI changes only. Mark non-applicable
template items N/A with a reason.

## Labels and triage

[`.github/labels.yml`](.github/labels.yml) is the source of truth for managed
labels. Maintainers use kind labels to describe the work, area labels to identify
affected components, and status labels only when action is needed.

### Kind labels

Keep GitHub's native labels:

- `bug`: behavior that does not work as intended.
- `enhancement`: a new capability or improvement.
- `documentation`: documentation work, including corrections and examples.
- `dependencies`: dependency updates.
- `question`: a request for clarification.
- `duplicate`: already tracked elsewhere; link the canonical issue.
- `invalid`: not an actionable issue for this repository.
- `wontfix`: a considered decision not to pursue the request; explain why.
- `good first issue`: a scoped, approachable task with clear acceptance criteria
  and enough guidance for a newcomer.
- `help wanted`: a well-defined task where maintainers welcome outside help.

Additional kind labels are `maintenance` for upkeep and refactoring,
`performance` for runtime or resource-use improvements, and `breaking change`
for incompatible user-facing, API, configuration, schema, or plugin changes.
Maintainers apply `breaking change`, `good first issue`, and `help wanted`
manually after assessing those criteria; file paths do not establish them.

### Area labels

Use one or more areas that describe the actual scope:

- Interfaces: `area: front-end`, `area: api`, `area: cli`.
- Core services: `area: back-end`, `area: orchestration`, `area: database`,
  `area: analysis`.
- Integrations and execution: `area: providers`, `area: provisioners`,
  `area: plugins`, `area: plugin-sdks`, `area: connectors`, `area: guest`.
- Operations: `area: deployment`, `area: ci`, `area: security`.

`area: back-end` is an umbrella and may overlap with more specific areas such as
`area: api` or `area: database`. Multiple areas are valid. Documentation work can
also carry component labels, for example `documentation` and `area: cli`.

Selecting a component in an issue form does **not** apply an area label.
Maintainers map that selection and the report's actual scope to the relevant
area labels during triage.

### Status labels

- `status: needs-triage`: the report needs an initial maintainer assessment.
  Remove it once the issue has been classified and its next step is understood.
- `status: needs-info`: progress needs additional information from the reporter.
  Remove it when the requested information is supplied or is no longer needed.
- `status: blocked`: progress depends on an identified prerequisite; link or
  explain the blocker and remove the label when it is resolved.

Labels do not assign priorities or mirror GitHub's open, closed, draft, or review
states. Maintainers assess scope, clarify next steps, and adjust labels as the
work changes; labels do not imply an assignee or a response-time commitment.

### Label automation

Once this collaboration setup is merged into the default `dev` branch, the
**Sync labels** workflow creates or updates catalog labels on pushes to that
branch or manual runs. Run it manually after merging if synchronization is
needed. It preserves labels outside the catalog, including existing native and
language labels.

The PR labeler adds area labels based on changed paths without removing labels
already present. Its `pull_request_target` workflow reads PR metadata without
checking out or executing PR code. This automation applies to pull requests,
not issue component dropdowns. Beyond issue-form defaults and Dependabot's
configured labels, kind and status labels require maintainer judgment.

## Code conventions

We try to follow [Rust API Guidelines](https://rust-lang.github.io/api-guidelines/about.html) and the [Rust Style Guide](https://doc.rust-lang.org/beta/style-guide/index.html).

## Git usage

We use the [Conventional Commits 1.0.0](https://www.conventionalcommits.org/en/v1.0.0/) specification to format our commits.

As for our workflow, we use the following with the following branch names :
- hotfix : `hotfix/<hotfix name>`
- feature : `feat/<feature name>`
- develop : `dev/<version number>`

![Git workflow](assets/git-workflow.png)

## Versioning

We use the [Semantic Versioning](https://semver.org/).

## Release notes

[`docs/changelog.mdx`](docs/changelog.mdx) is the source of release notes. Pull requests with user-facing changes add them to its `<Update label="Unreleased">` entry. Before tagging a release, turn that entry into the release's entry in the commit you tag:

```sh
python3 .github/scripts/changelog.py release v0.1.0-alpha.12
```

The release workflow publishes that entry as the GitHub release notes, followed by the commit log, and fails before building when the tag has no entry.
