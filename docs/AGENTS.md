# Mintlify documentation project

## Project context

- This is a documentation project on the Mintlify platform
- We use MDX files with YAML frontmatter
- Navigation is configured in `docs.json`
- We follow technical writing best practices

## Writing standards

- Use second person ("you") for instructions
- Write in active voice and present tense
- Use sentence case for headings ("Getting started", not "Getting Started")
- Start procedures with prerequisites
- Include expected outcomes for major steps
- Keep sentences concise but informative
- Never use marketing language ("powerful", "seamless", "robust")

Follow the audience, content type, and terminology rules in `.mintlify/AGENTS.md` too. Mintlify's agent reads that file.

## Simplified Technical English

Use the `asd-ste100` skill whenever you write or edit prose in an MDX page.

- Use Strict mode for procedure steps, warnings, and error explanations. Use STE-flavored mode for everything else.
- Keep every fact, condition, number, and hedge ("may", "usually"). If a shorter sentence would lose one, keep the longer sentence.
- Do not change code, quoted program output, UI labels, or link targets. Do not reword an existing heading: other pages link to its anchor.
- Passive voice is acceptable when the actor is unknown or does not matter.
- Run `python3 .agents/skills/asd-ste100/scripts/ste-lint.py --disable synonym-rotation <page.mdx>` on each page you change. Fix the semicolon, long-sentence, phrasal-verb, nominalization, and marketing-adjective findings, except in code or where a fix would change the meaning. Passive-voice and present-perfect findings are advisory.
- Do not rewrite released changelog entries for style.

## Required page structure

Every page must start with frontmatter:

---
title: "Clear, specific title"
description: "Concise description for SEO and navigation."
keywords: ["relevant", "keywords", "here"]
---

## Mintlify components

### docs.json

- Refer to the [docs.json schema](https://mintlify.com/docs.json) when modifying navigation or site settings

### Callouts

- `<Note>` for helpful supplementary information
- `<Warning>` for important cautions and breaking changes
- `<Info>` for neutral contextual information
- `<Check>` for success confirmations

### Code examples

- All code blocks must have a language tag
- Use `<CodeGroup>` for multiple language examples
- Use `<RequestExample>` and `<ResponseExample>` for API docs

### Procedures

- Use `<Steps>` for sequential instructions
- Include verification steps with `<Check>` when relevant

### Content organization

- Use `<Tabs>` for platform-specific content
- Use `<Accordion>` for progressive disclosure
- Use `<Card>` and `<Columns>` for highlighting content
- Wrap images in `<Frame>` with descriptive alt text

## Accessibility

Follow the [Mintlify accessibility guide](https://www.mintlify.com/docs/guides/accessibility).

- Give every image alt text that says what it shows and why it is there, and describe its information in the text as well. Give every iframe and video a `title`, and every custom SVG diagram `role="img"` and an `aria-label`.
- Use headings in order without skipping levels, and do not add an H1: it comes from `title`.
- Write link text that names the destination. Never use "click here", "here", or "learn more".
- Give every table column a header, including the first one.
- Do not convey information by color or symbols alone: write "Yes" or "No" instead of ✓ or an empty cell.
- Colors in `docs.json` and `custom.css` need a contrast ratio of 4.5:1 for text in light and dark mode.
- Run `mint a11y` before finishing. CI runs it on every docs change.

## SEO

Follow the [Mintlify SEO guide](https://www.mintlify.com/docs/guides/seo). `python3 .github/scripts/check-docs-seo.py` checks the frontmatter rules; CI runs it on every docs change.

- `title`: the page heading, without "Malbox"; at most 28 characters so it doesn't wrap on desktop, primary keyword first, phrased the way people search, unique. Put a shorter navigation label in `sidebarTitle`.
- `"og:title"`: always `"Malbox - <title>"`. Mintlify uses it as the browser tab and search result title.
- `description`: 130–160 characters, active voice, says what the reader can do or learn, unique.
- `keywords`: a list of the terms people search for.
- Link each new page from related pages with descriptive link text, so no page is reachable from the navigation alone.

## Changelog

`changelog.mdx` holds one `<Update>` per GitHub release, and each release's GitHub notes are generated from its entry.

- Add changes to the `<Update label="Unreleased">` entry at the top. Create it above the latest release if it is missing. Never add dated or weekly entries.
- Never rename the Unreleased entry yourself: `.github/scripts/changelog.py release <tag>` turns it into the release entry (`label` is the date, `description` is the tag).
- Only edit a released entry to fix a mistake in it.
- Use Markdown, root-relative links, and whole-line `<Note>`, `<Info>`, `<Tip>`, `<Check>`, or `<Warning>` callouts. Other components cannot be converted to GitHub release notes.

## Internal links

Use root-relative paths: `/guides/quickstart`, not `../quickstart` or full URLs.

## Quality checklist

Before finishing any documentation task:
- Verify all code blocks have language tags
- Check that frontmatter includes title, description, and keywords
- Confirm internal links use root-relative paths
- Read changes aloud to catch awkward phrasing
