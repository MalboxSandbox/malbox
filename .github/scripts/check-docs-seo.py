#!/usr/bin/env python3
"""Check the SEO metadata of every docs page.

Rules follow https://www.mintlify.com/docs/guides/seo:
- `title`: the page heading; at most 28 characters, so it stays on one line
  beside the "Copy page" button on a 1440-pixel-wide window; unique.
- `og:title`: "Malbox - <title>", at most 60 characters. Mintlify uses it as the
  browser and search result title, so every page reads "Malbox - <subject>"
  while its heading stays without the product name. The home page may name
  its own subject.
- `description`: 130 to 160 characters; unique.
- `keywords`: a non-empty list.
  The home page keeps its own description and needs no keywords.
- No H1 in the page body: Mintlify renders `title` as the H1.

Usage: check-docs-seo.py [page.mdx ...]   (default: every page under docs/)
"""

import re
import sys
from pathlib import Path

DOCS = Path(__file__).resolve().parents[2] / "docs"
SKIP_DIRS = {"snippets", "node_modules", ".agents", ".claude"}
TITLE_MAX = 28
OG_PREFIX = "Malbox - "
HOME = "index.mdx"
DESC_MIN, DESC_MAX = 130, 160

FRONTMATTER = re.compile(r"\A---\n(.*?)\n---\n", re.S)
FIELD = re.compile(r'^"?(title|og:title|description|keywords)"?:\s*(.*)$', re.M)
FENCE = re.compile(r"^\s*(```|~~~)")


def unquote(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        return value[1:-1].replace('\\"', '"')
    return value


def has_h1(body: str) -> bool:
    in_fence = False
    for line in body.splitlines():
        if FENCE.match(line):
            in_fence = not in_fence
        elif not in_fence and re.match(r"^# ", line):
            return True
    return False


def pages(args: list[str]) -> list[Path]:
    if args:
        return [Path(a).resolve() for a in args]
    return sorted(p for p in DOCS.rglob("*.mdx") if not SKIP_DIRS & set(p.relative_to(DOCS).parts))


def main() -> int:
    errors: list[str] = []
    seen: dict[str, dict[str, str]] = {"title": {}, "description": {}}
    # Uniqueness is checked against every page even when only some are named.
    for path in pages([]):
        m = FRONTMATTER.match(path.read_text())
        if not m:
            continue
        fields = {k: unquote(v) for k, v in FIELD.findall(m.group(1))}
        for key in seen:
            if fields.get(key):
                seen[key].setdefault(fields[key], str(path.relative_to(DOCS)))

    for path in pages(sys.argv[1:]):
        rel = str(path.relative_to(DOCS))
        text = path.read_text()
        m = FRONTMATTER.match(text)
        if not m:
            errors.append(f"{rel}: missing frontmatter")
            continue
        fields = {k: unquote(v) for k, v in FIELD.findall(m.group(1))}
        title, desc, keywords = fields.get("title", ""), fields.get("description", ""), fields.get("keywords", "")
        if not title:
            errors.append(f"{rel}: missing title")
        elif len(title) > TITLE_MAX:
            errors.append(f"{rel}: title is {len(title)} characters, max {TITLE_MAX}: {title}")
        og_title = fields.get("og:title", "")
        wanted = f"{OG_PREFIX}{title}"
        if rel == HOME:
            if not og_title.startswith(OG_PREFIX) or len(og_title) > len(OG_PREFIX) + TITLE_MAX:
                errors.append(f'{rel}: "og:title" must be "{OG_PREFIX}<subject>", at most 60 characters')
        elif og_title != wanted:
            errors.append(f'{rel}: "og:title" must be "{wanted}"')
        if rel != HOME:
            if not DESC_MIN <= len(desc) <= DESC_MAX:
                errors.append(f"{rel}: description is {len(desc)} characters, want {DESC_MIN}-{DESC_MAX}")
            if not re.fullmatch(r"\[\s*\S.*\]", keywords):
                errors.append(f"{rel}: keywords must be a non-empty list")
        for key, value in (("title", title), ("description", desc)):
            owner = seen[key].get(value)
            if value and owner and owner != rel:
                errors.append(f"{rel}: same {key} as {owner}")
        if has_h1(text[m.end():]):
            errors.append(f"{rel}: H1 in the body; the title is the H1")

    for error in errors:
        print(error)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
