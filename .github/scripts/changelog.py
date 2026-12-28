#!/usr/bin/env python3
"""Keep docs/changelog.mdx and the GitHub release notes in sync.

docs/changelog.mdx is the source of release notes. Changes land in an
`<Update label="Unreleased">` entry; each release is an `<Update>` whose
`description` is its tag.

  changelog.py release <tag> [--date YYYY-MM-DD]
      Turn the Unreleased entry into the entry for <tag>. Run it in the
      commit you tag.
  changelog.py notes <tag>
      Print the entry for <tag> as GitHub Markdown. Fails when the entry
      is missing, so a tag cannot be released without docs release notes.
"""

import argparse
import datetime
import re
import sys
from pathlib import Path

CHANGELOG = Path(__file__).resolve().parents[2] / "docs" / "changelog.mdx"
DOCS_URL = "https://docs.malbox.app"

UNRELEASED = re.compile(r'^<Update label="Unreleased"[^>]*>$', re.M)
# Mintlify callouts that map onto GitHub alerts. Only whole-line tags are
# converted; any other component would reach GitHub as raw JSX.
ALERTS = {"Note": "NOTE", "Info": "NOTE", "Tip": "TIP", "Check": "TIP", "Warning": "WARNING", "Danger": "CAUTION"}
COMPONENT_LINE = re.compile(r"^\s*<(/?)([A-Z]\w*)[^>]*>\s*$")
COMPONENT_ANY = re.compile(r"</?[A-Z]\w*[\s/>]")
INLINE_CODE = re.compile(r"`[^`]*`")
ROOT_LINK = re.compile(r"\]\(/")


def fail(msg: str) -> None:
    sys.exit(f"changelog.py: {msg}")


def label_for(date: datetime.date) -> str:
    return f"{date:%B} {date.day}, {date.year}"


def anchor(label: str) -> str:
    return re.sub(r"\s+", "-", re.sub(r"[^\w\s-]", "", label.lower()).strip())


def entry(text: str, tag: str) -> tuple[str, str]:
    """Return the label and body of the entry whose description is `tag`."""
    m = re.search(
        rf'^<Update label="([^"]+)" description="{re.escape(tag)}"[^>]*>\n(.*?)^</Update>$',
        text,
        re.M | re.S,
    )
    if not m:
        fail(f'no <Update description="{tag}"> entry in {CHANGELOG}; run `changelog.py release {tag}` before tagging')
    return m.group(1), m.group(2)


def release(tag: str, date: datetime.date) -> None:
    text = CHANGELOG.read_text()
    if re.search(rf'^<Update [^>]*description="{re.escape(tag)}"', text, re.M):
        fail(f"{CHANGELOG} already has an entry for {tag}")
    matches = UNRELEASED.findall(text)
    if len(matches) != 1:
        fail(f'expected one <Update label="Unreleased"> entry in {CHANGELOG}, found {len(matches)}')
    tags = ' tags={["Pre-release"]}' if "-" in tag else ""
    header = f'<Update label="{label_for(date)}" description="{tag}"{tags}>'
    CHANGELOG.write_text(UNRELEASED.sub(header, text, count=1))
    print(f"{CHANGELOG}: Unreleased -> {tag} ({label_for(date)})")


def to_github(body: str) -> str:
    out, alert = [], None
    for line in body.strip("\n").splitlines():
        tag = COMPONENT_LINE.match(line)
        if tag:
            closing, name = tag.groups()
            if name not in ALERTS:
                fail(f"<{name}> has no GitHub equivalent; use Markdown or {', '.join(ALERTS)} in release entries")
            if closing:
                alert = None
            else:
                alert = name
                out.append(f"> [!{ALERTS[name]}]")
            continue
        if COMPONENT_ANY.search(INLINE_CODE.sub("", line)):
            fail(f"inline component has no GitHub equivalent: {line.strip()}")
        line = ROOT_LINK.sub(f"]({DOCS_URL}/", line)
        out.append(f"> {line}".rstrip() if alert else line)
    return "\n".join(out)


def notes(tag: str) -> None:
    label, body = entry(CHANGELOG.read_text(), tag)
    print(to_github(body))
    print(f"\nRelease notes in the docs: {DOCS_URL}/changelog#{anchor(label)}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="cmd", required=True)
    rel = sub.add_parser("release", help="turn the Unreleased entry into the entry for a tag")
    rel.add_argument("tag")
    rel.add_argument("--date", type=datetime.date.fromisoformat, default=datetime.date.today())
    sub.add_parser("notes", help="print a release entry as GitHub Markdown").add_argument("tag")
    args = parser.parse_args()
    if args.cmd == "release":
        release(args.tag, args.date)
    else:
        notes(args.tag)


if __name__ == "__main__":
    main()
