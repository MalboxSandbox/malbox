#!/usr/bin/env python3
"""Scan one file with every YARA rule file below a rules directory (yara-x).

Usage: yara-scan [--timeout SECONDS] <rules-dir> <sample>

Each `.yar`/`.yara` file is compiled in its own namespace (its path relative
to the rules root), so a file that does not compile (unknown module such as
`magic`/`cuckoo`, syntax error, ...) loses only its own broken rules: yara-x
keeps the compiler usable after a failed `add_source` and drops just the rules
that failed. Such files are reported with their errors.

The externals signature-base (LOKI/THOR) rules expect are defined:
`filename` (sample base name), `filepath` (sample path), `extension`
(lower-case, with the dot, e.g. ".exe"), `filetype` (LOKI's magic-based type
from `misc/file-type-signatures.txt` of the rule set, "UNKNOWN" when no
signature matches or the file is absent) and `owner` ("", file ownership is
meaningless for a submitted sample).

Match limits: the scanner stops counting a pattern at MAX_MATCHES_PER_PATTERN
matches (`count_capped` is then true); at most MAX_MATCH_DETAILS matches per
pattern are detailed, each with at most MAX_DATA_BYTES bytes of data.

Prints one JSON document on stdout; exits 1 when the sample cannot be scanned
(unreadable, scan timeout).
"""

import argparse
import importlib.metadata
import json
import mmap
import os
import sys
import time

import yara_x

MAX_MATCHES_PER_PATTERN = 10000
MAX_MATCH_DETAILS = 25
MAX_DATA_BYTES = 64
RULE_SUFFIXES = (".yar", ".yara")
EXTERNALS = ("filename", "filepath", "extension", "filetype", "owner")
FILETYPE_SIGNATURES = os.path.join("misc", "file-type-signatures.txt")


def rules_root(path):
    """The rules directory, or the single directory a dataset archive wraps it in."""
    entries = os.listdir(path)
    if len(entries) == 1 and os.path.isdir(os.path.join(path, entries[0])):
        return os.path.join(path, entries[0])
    return path


def rule_files(root):
    found = []
    for directory, dirs, files in os.walk(root):
        dirs.sort()
        for name in files:
            if name.lower().endswith(RULE_SUFFIXES):
                found.append(os.path.relpath(os.path.join(directory, name), root))
    return sorted(found)


def load_filetype_signatures(root):
    """LOKI's `misc/file-type-signatures.txt`: `HEX BYTES;Type` per line, first match wins."""
    signatures = {}
    try:
        with open(os.path.join(root, FILETYPE_SIGNATURES), encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if not line or line.startswith("#") or ";" not in line:
                    continue
                sig, description = line.split(";", 1)
                try:
                    signatures[bytes.fromhex(sig.replace(" ", ""))] = description.strip()
                except ValueError:
                    continue
    except FileNotFoundError:
        pass
    return signatures


def file_type(head, signatures):
    for sig, description in signatures.items():
        if head.startswith(sig):
            return description
    return "UNKNOWN"


def diagnostic(entry):
    return {
        "code": entry.get("code", ""),
        "title": entry.get("title", ""),
        "line": entry.get("line"),
        "column": entry.get("column"),
        "message": entry.get("text", ""),
    }


def compile_rules(root, files):
    compiler = yara_x.Compiler(relaxed_re_syntax=True)
    for name in EXTERNALS:
        compiler.define_global(name, "")
    entries = []
    seen_errors = seen_warnings = 0
    for rel in files:
        entry = {"path": rel, "errors": [], "warnings": []}
        with open(os.path.join(root, rel), "rb") as fh:
            raw = fh.read()
        try:
            source = raw.decode("utf-8")
        except UnicodeDecodeError:
            source = raw.decode("utf-8", errors="replace")
            entry["warnings"].append({
                "code": "invalid_utf8", "title": "file is not valid UTF-8",
                "line": None, "column": None,
                "message": "invalid UTF-8 bytes were replaced with U+FFFD before compiling",
            })
        compiler.new_namespace(rel)
        try:
            compiler.add_source(source, origin=rel)
        except yara_x.CompileError:
            pass  # recorded in compiler.errors(); the file's other rules still compile
        errors, warnings = compiler.errors(), compiler.warnings()
        entry["errors"].extend(diagnostic(x) for x in errors[seen_errors:])
        entry["warnings"].extend(diagnostic(x) for x in warnings[seen_warnings:])
        seen_errors, seen_warnings = len(errors), len(warnings)
        entries.append(entry)
    rules = compiler.build()
    per_namespace = {}
    for rule in rules:
        per_namespace[rule.namespace] = per_namespace.get(rule.namespace, 0) + 1
    for entry in entries:
        entry["rules"] = per_namespace.get(entry["path"], 0)
        if not entry["errors"]:
            entry["status"] = "compiled"
        elif entry["rules"]:
            entry["status"] = "partial"
        else:
            entry["status"] = "failed"
    return rules, entries


def plain(value):
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return value


def preview(data):
    """Printable rendering of match bytes; UTF-16LE text is shown decoded."""
    if len(data) >= 4 and len(data) % 2 == 0 and all(b == 0 for b in data[1::2]) \
            and all(32 <= b < 127 for b in data[0::2]):
        return data[0::2].decode("ascii"), "utf-16le"
    return "".join(chr(b) if 32 <= b < 127 else "." for b in data), "ascii"


def match_detail(view, match):
    offset, length = match.offset, match.length
    data = bytes(view[offset:offset + min(length, MAX_DATA_BYTES)])
    key = match.xor_key
    text, encoding = preview(bytes(b ^ key for b in data) if key else data)
    return {
        "offset": offset,
        "offset_hex": f"0x{offset:x}",
        "length": length,
        "xor_key": key,
        "xor_key_hex": f"0x{key:02x}" if key is not None else None,
        "data_hex": data.hex(),
        "data_truncated": length > len(data),
        "preview": text,
        "preview_encoding": encoding,
    }


def score_of(metadata):
    for key, value in metadata:
        if key == "score":
            if isinstance(value, bool):
                return None
            if isinstance(value, int):
                return value
            if isinstance(value, str) and value.strip().isdigit():
                return int(value.strip())
            return None
    return None


def matching_rule(view, rule):
    metadata = [{"key": key, "value": plain(value)} for key, value in rule.metadata]
    patterns = []
    for pattern in rule.patterns:
        found = pattern.matches
        patterns.append({
            "identifier": pattern.identifier,
            "count": len(found),
            "count_capped": len(found) >= MAX_MATCHES_PER_PATTERN,
            "matches": [match_detail(view, m) for m in found[:MAX_MATCH_DETAILS]],
        })
    return {
        "identifier": rule.identifier,
        "namespace": rule.namespace,
        "tags": list(rule.tags),
        "score": score_of(rule.metadata),
        "metadata": metadata,
        "patterns": patterns,
    }


def main():
    parser = argparse.ArgumentParser(prog="yara-scan")
    parser.add_argument("--timeout", type=int, default=120, help="scan timeout in seconds")
    parser.add_argument("rules_dir")
    parser.add_argument("sample")
    args = parser.parse_args()

    root = rules_root(args.rules_dir)
    files = rule_files(root)
    if not files:
        sys.exit(f"yara-scan: no .yar/.yara files below {args.rules_dir}")

    started = time.monotonic()
    rules, entries = compile_rules(root, files)
    compile_secs = time.monotonic() - started

    try:
        size = os.path.getsize(args.sample)
        with open(args.sample, "rb") as fh:
            head = fh.read(64)
    except OSError as e:
        sys.exit(f"yara-scan: cannot read sample: {e}")
    name = os.path.basename(args.sample)
    externals = {
        "filename": name,
        "filepath": args.sample,
        "extension": os.path.splitext(name)[1].lower(),
        "filetype": file_type(head, load_filetype_signatures(root)),
        "owner": "",
    }

    scanner = yara_x.Scanner(rules)
    scanner.set_timeout(args.timeout)
    scanner.max_matches_per_pattern(MAX_MATCHES_PER_PATTERN)
    for key, value in externals.items():
        scanner.set_global(key, value)

    started = time.monotonic()
    try:
        results = scanner.scan_file(args.sample)
    except yara_x.TimeoutError:
        sys.exit(f"yara-scan: scan timed out after {args.timeout} s")
    except yara_x.ScanError as e:
        sys.exit(f"yara-scan: scan failed: {e}")
    scan_secs = time.monotonic() - started

    matches = []
    if results.matching_rules:
        with open(args.sample, "rb") as fh:
            view = mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ) if size else b""
            try:
                matches = [matching_rule(view, rule) for rule in results.matching_rules]
            finally:
                if size:
                    view.close()

    doc = {
        "yara_x_version": importlib.metadata.version("yara-x"),
        "sample": {"path": args.sample, "size": size},
        "externals": externals,
        "limits": {
            "max_matches_per_pattern": MAX_MATCHES_PER_PATTERN,
            "max_match_details": MAX_MATCH_DETAILS,
            "max_data_bytes": MAX_DATA_BYTES,
            "timeout_secs": args.timeout,
        },
        "ruleset": {
            "root": os.path.relpath(root, args.rules_dir) if root != args.rules_dir else ".",
            "files_total": len(entries),
            "files_compiled": sum(e["status"] == "compiled" for e in entries),
            "files_partial": sum(e["status"] == "partial" for e in entries),
            "files_failed": sum(e["status"] == "failed" for e in entries),
            "rules": sum(e["rules"] for e in entries),
            "warnings": sum(len(e["warnings"]) for e in entries),
            "modules": sorted(rules.imports()),
            "files": entries,
        },
        "timing": {"compile_secs": round(compile_secs, 3), "scan_secs": round(scan_secs, 3)},
        "matches": matches,
    }
    json.dump(doc, sys.stdout, ensure_ascii=False)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
