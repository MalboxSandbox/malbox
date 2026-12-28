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
- Relative paths for internal links

## Git workflow
- NEVER use --no-verify when committing
- Ask how to handle uncommitted changes before starting
- Create a new branch when no clear branch exists for changes
- Commit frequently throughout development
- NEVER skip or disable pre-commit hooks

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
