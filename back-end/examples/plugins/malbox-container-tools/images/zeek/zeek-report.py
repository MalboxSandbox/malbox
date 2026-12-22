#!/usr/bin/env python3
"""zeek-report: run Zeek over one pcap, print one JSON document.

Usage: zeek-report.py <pcap> <out dir>

Runs `zeek -C -r <pcap> LogAscii::use_json=T frameworks/files/hash-all-files`
in <out dir> and summarises the JSON logs it writes there (each optional):

  {"zeek_version",
   "conn":  [top MAX_ROWS by orig_bytes + resp_bytes: id.orig_h, id.resp_h,
             id.resp_p, proto, service, duration, orig_bytes, resp_bytes],
   "conn_total",
   "dns":   [unique query, qtype_name, rcode_name with the union of answers],
   "http":  [unique host, uri, method, status_code, user_agent],
   "ssl":   [unique server_name, version, validation_status],
   "files": [unique sha256: mime_type, sha256, filename, total_bytes],
   "errors": [...]}

A failing Zeek run is reported in `errors`; the document is still printed and
the exit code is 0.
"""

import json
import os
import subprocess
import sys

TIMEOUT = 540
MAX_ROWS = 500
MAX_STDERR = 4000


def zeek_version():
    try:
        proc = subprocess.run(["zeek", "--version"], capture_output=True, text=True, errors="replace",
                              timeout=30, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return None
    words = proc.stdout.split()
    return words[-1] if words else None


def records(name, errors):
    try:
        fh = open(name, encoding="utf-8", errors="replace")
    except FileNotFoundError:
        return []
    except OSError as e:
        errors.append(f"cannot read {name}: {e}")
        return []
    rows, bad = [], 0
    with fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError:
                bad += 1
    if bad:
        errors.append(f"{bad} {name} lines are not JSON")
    return rows


def unique(rows, keys):
    seen = {}
    for row in rows:
        picked = {k: row.get(k) for k in keys}
        seen.setdefault(json.dumps(picked, sort_keys=True), picked)
    return list(seen.values())[:MAX_ROWS]


def main():
    if len(sys.argv) != 3:
        sys.exit("usage: zeek-report.py <pcap> <out dir>")
    pcap, out = os.path.abspath(sys.argv[1]), sys.argv[2]
    os.makedirs(out, exist_ok=True)
    os.chdir(out)
    errors = []
    try:
        proc = subprocess.run(
            ["zeek", "-C", "-r", pcap, "LogAscii::use_json=T", "frameworks/files/hash-all-files"],
            capture_output=True, text=True, errors="replace", timeout=TIMEOUT, check=False,
        )
        if proc.returncode != 0:
            stderr = (proc.stderr.strip() or proc.stdout.strip())[-MAX_STDERR:]
            errors.append(f"zeek exited with {proc.returncode}: {stderr}")
    except subprocess.TimeoutExpired:
        errors.append(f"zeek timed out after {TIMEOUT} s")
    except OSError as e:
        errors.append(f"cannot run zeek: {e}")

    conn = records("conn.log", errors)
    conn.sort(key=lambda c: -((c.get("orig_bytes") or 0) + (c.get("resp_bytes") or 0)))
    conn_keys = ("id.orig_h", "id.resp_h", "id.resp_p", "proto", "service", "duration",
                 "orig_bytes", "resp_bytes")

    dns = {}
    for row in records("dns.log", errors):
        if not row.get("query"):
            continue
        key = (row.get("query"), row.get("qtype_name"))
        entry = dns.setdefault(key, {"query": key[0], "qtype_name": key[1],
                                     "rcode_name": row.get("rcode_name"), "answers": []})
        entry["rcode_name"] = entry["rcode_name"] or row.get("rcode_name")
        entry["answers"].extend(a for a in row.get("answers") or [] if a not in entry["answers"])

    files = {}
    for row in records("files.log", errors):
        picked = {k: row.get(k) for k in ("mime_type", "sha256", "filename", "total_bytes")}
        files.setdefault(picked["sha256"] or json.dumps(picked, sort_keys=True), picked)

    doc = {
        "zeek_version": zeek_version(),
        "conn": [{k: c.get(k) for k in conn_keys} for c in conn[:MAX_ROWS]],
        "conn_total": len(conn),
        "dns": list(dns.values())[:MAX_ROWS],
        "http": unique(records("http.log", errors), ("host", "uri", "method", "status_code", "user_agent")),
        "ssl": unique(records("ssl.log", errors), ("server_name", "version", "validation_status")),
        "files": list(files.values())[:MAX_ROWS],
        "errors": errors,
    }
    json.dump(doc, sys.stdout, ensure_ascii=False)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
