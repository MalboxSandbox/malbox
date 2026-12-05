#!/usr/bin/env python3
"""Detect It Easy for malbox-container-tools: one JSON document on stdout.

Runs `diec` four times on the sample, since its modes are exclusive:
  scan     deep + heuristic + recursive (overlay/resources/archives) + all
           file types, verbose, with scan messages (`-j -d -u -r -a -b -M`)
  entropy  per-region entropy (`-j -e`)
  info     file information (`-j -i`)
  format   structural format check (`-j -S "Check format"`)
and merges them:
  {"version", "scan": {"detects": [...]}, "messages": [{level, source, text}],
   "entropy": {...}, "info": {...}, "format_check": [{level, code, text}],
   "warnings": [...]}
Exits non-zero only when the detection scan itself yields nothing usable.
"""

import json
import re
import subprocess
import sys

DIEC = "diec"
SCAN = ["-j", "-d", "-u", "-r", "-a", "-b", "-M"]
# "[INFO] [HEUR/EMU] text" (source optional).
MESSAGE = re.compile(r"^\[(?P<level>[A-Za-z]+)\]\s*(?:\[(?P<source>[^\]]+)\]\s*)?(?P<text>.*)$")
# "[Warning](0002) OptionalHeader.CheckSum: Corrupted data: 00000000"
CHECK = re.compile(r"^\[(?P<level>[A-Za-z]+)\]\((?P<code>[^)]*)\)\s*(?P<text>.*)$")


def run(what, args, warnings):
    """stdout of `diec args`, or None (with a warning naming `what`) when it failed."""
    try:
        proc = subprocess.run([DIEC, *args], capture_output=True, text=True, errors="replace")
    except OSError as e:
        warnings.append(f"{what}: {e}")
        return None
    if proc.returncode != 0:
        warnings.append(f"{what}: diec exited {proc.returncode}: {proc.stderr.strip()[-500:]}")
    return proc.stdout


def split_json(text, what, warnings):
    """(lines before the JSON document, the parsed document)."""
    lines = text.splitlines()
    start = next((i for i, line in enumerate(lines) if line.startswith("{")), None)
    if start is None:
        warnings.append(f"{what}: no JSON in diec output")
        return lines, None
    try:
        return lines[:start], json.loads("\n".join(lines[start:]))
    except json.JSONDecodeError as e:
        warnings.append(f"{what}: invalid JSON from diec: {e}")
        return lines[:start], None


def version(warnings):
    out = run("version", ["--version"], warnings) or ""
    m = re.search(r"v?(\d+\.\d+(?:\.\d+)?)", out)
    return m.group(1) if m else None


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: die-scan <sample>")
    sample = sys.argv[1]
    warnings = []
    doc = {"version": version(warnings)}

    out = run("scan", [*SCAN, sample], warnings)
    if out is None:
        sys.exit("die-scan: diec could not be run")
    before, scan = split_json(out, "scan", warnings)
    if scan is None:
        sys.exit(f"die-scan: diec scan produced no result: {'; '.join(warnings)}")
    doc["scan"] = scan
    messages = []
    for line in before:
        line = line.strip()
        if not line:
            continue
        m = MESSAGE.match(line)
        if m:
            messages.append({"level": m["level"].lower(), "source": m["source"] or "", "text": m["text"]})
        else:
            messages.append({"level": "", "source": "", "text": line})
    doc["messages"] = messages

    out = run("entropy", ["-j", "-e", sample], warnings)
    if out is not None:
        doc["entropy"] = split_json(out, "entropy", warnings)[1]

    out = run("info", ["-j", "-i", sample], warnings)
    if out is not None:
        info = split_json(out, "info", warnings)[1]
        if isinstance(info, dict) and isinstance(info.get("data"), dict):
            info = info["data"].get("Info", info["data"])
        doc["info"] = info

    out = run("format check", ["-j", "-S", "Check format", sample], warnings)
    checks = []
    if out is not None:
        data = (split_json(out, "format check", warnings)[1] or {}).get("data")
        if isinstance(data, dict):
            for key in sorted(data, key=lambda k: int(k) if k.isdigit() else 0):
                text = str(data[key])
                m = CHECK.match(text)
                if m:
                    checks.append({"level": m["level"].lower(), "code": m["code"], "text": m["text"]})
                else:
                    checks.append({"level": "", "code": "", "text": text})
    doc["format_check"] = checks
    doc["warnings"] = warnings
    json.dump(doc, sys.stdout, ensure_ascii=False)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
