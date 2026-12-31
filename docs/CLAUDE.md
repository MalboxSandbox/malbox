# Malbox documentation using Mintlify

## Working relationship
- You can push back on ideas-this can lead to better documentation. Cite sources and explain your reasoning when you do so
- ALWAYS ask for clarification rather than making assumptions
- NEVER lie, guess, or make up anything

## Project context
- Format: MDX files with YAML frontmatter
- Config: docs.json for navigation, theme, settings
- Components: Mintlify components

## Content strategy
- Document just enough for user success - not too much, not too little
- Prioritize accuracy and usability
- Make content evergreen when possible
- Search for existing content before adding anything new. Avoid duplication unless it is done for a strategic reason
- Check existing patterns for consistency
- Start by making the smallest reasonable changes

## docs.json

- Refer to the [docs.json schema](https://mintlify.com/docs.json) when building the docs.json file and site navigation

## Frontmatter requirements for pages
- title: Clear, descriptive page title
- description: Concise summary for SEO/navigation

## Writing standards
- Second-person voice ("you")
- Prerequisites at start of procedural content
- Test all code examples before publishing
- Match style and formatting of existing pages
- Include both basic and advanced use cases
- Language tags on all code blocks
- Alt text on all images
- Root-relative paths for internal links (`/plugins/overview`)

Follow the audience, content type, and terminology rules in `.mintlify/AGENTS.md` too. Mintlify's agent reads that file.

## Simplified Technical English

Use the `asd-ste100` skill whenever you write or edit prose in an MDX page.

- Use Strict mode for procedure steps, warnings, and error explanations. Use STE-flavored mode for everything else.
- Keep every fact, condition, number, and hedge ("may", "usually"). If a shorter sentence would lose one, keep the longer sentence.
- Do not change code, quoted program output, UI labels, or link targets. Do not reword an existing heading: other pages link to its anchor.
- Passive voice is acceptable when the actor is unknown or does not matter.
- Run `python3 .agents/skills/asd-ste100/scripts/ste-lint.py --disable synonym-rotation <page.mdx>` on each page you change. Fix the semicolon, long-sentence, phrasal-verb, nominalization, and marketing-adjective findings, except in code or where a fix would change the meaning. Passive-voice and present-perfect findings are advisory.
- Do not rewrite released changelog entries for style.

## Git workflow
- NEVER use --no-verify when committing
- Ask how to handle uncommitted changes before starting
- Create a new branch when no clear branch exists for changes
- Commit frequently throughout development
- NEVER skip or disable pre-commit hooks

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

## Do not
- Skip frontmatter on any MDX file
- Use absolute URLs for internal links
- Include untested code examples
- Make assumptions - always ask for clarification
