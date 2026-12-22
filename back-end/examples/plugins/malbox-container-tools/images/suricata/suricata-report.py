#!/usr/bin/env python3
"""suricata-report: run Suricata over one pcap, print one JSON document.

Usage: suricata-report.py <pcap> <out dir>

Runs `suricata -r <pcap> -l <out dir> -k none --runmode single` with the ET
Open rule set baked into the image (`suricata-update` at image build time; the
date is in /opt/malbox-rules-date), then summarises `<out dir>/eve.json`:

  {"suricata_version", "rules_date", "alert_count",
   "alerts": [first MAX_ALERTS by ts: ts, signature, signature_id, category,
              severity, src_ip, src_port, dest_ip, dest_port, proto, app_proto],
   "dns":  [unique rrname/rrtype with the union of their answers],
   "http": [unique hostname, url, http_method, status, http_user_agent],
   "tls":  [unique sni, version, ja3 (hash, when JA3 is enabled)],
   "errors": [...]}

A failing Suricata run (non-zero exit, timeout, no eve.json) is reported in
`errors`; the document is still printed and the exit code is 0, so the report
shows what was found.
"""

import json
import os
import subprocess
import sys

RULES = "/var/lib/suricata/rules/suricata.rules"
RULES_DATE = "/opt/malbox-rules-date"
TIMEOUT = 540
MAX_ALERTS = 500
MAX_ROWS = 500
MAX_STDERR = 4000


def read_text(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return fh.read().strip()
    except OSError:
        return None


def suricata_version():
    try:
        proc = subprocess.run(["suricata", "-V"], capture_output=True, text=True, errors="replace",
                              timeout=30, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return None
    words = (proc.stdout + proc.stderr).split()
    for i, word in enumerate(words):
        if word == "version" and i + 1 < len(words):
            return words[i + 1]
    return None


def run_suricata(pcap, out, errors):
    args = [
        "suricata", "-r", pcap, "-l", out, "-k", "none", "--runmode", "single",
        "-S", RULES, "--set", "unix-command.enabled=no",
    ]
    try:
        proc = subprocess.run(args, capture_output=True, text=True, errors="replace",
                              timeout=TIMEOUT, check=False)
    except subprocess.TimeoutExpired:
        errors.append(f"suricata timed out after {TIMEOUT} s")
        return
    except OSError as e:
        errors.append(f"cannot run suricata: {e}")
        return
    if proc.returncode != 0:
        stderr = (proc.stderr.strip() or proc.stdout.strip())[-MAX_STDERR:]
        errors.append(f"suricata exited with {proc.returncode}: {stderr}")


def events(path, errors):
    try:
        fh = open(path, encoding="utf-8", errors="replace")
    except OSError as e:
        errors.append(f"no eve.json: {e}")
        return
    with fh:
        bad = 0
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                yield json.loads(line)
            except json.JSONDecodeError:
                bad += 1
        if bad:
            errors.append(f"{bad} eve.json lines are not JSON")


def dns_records(dns):
    """(rrname, rrtype, answers) of one eve `dns` object, eve versions 2 and 3."""
    answers = [a.get("rdata") for a in dns.get("answers") or [] if a.get("rdata") is not None]
    queries = dns.get("queries")
    if queries:
        for q in queries:
            yield q.get("rrname"), q.get("rrtype"), answers
    elif dns.get("rrname") is not None:
        yield dns.get("rrname"), dns.get("rrtype"), answers
    else:
        for a in dns.get("answers") or []:
            yield a.get("rrname"), a.get("rrtype"), [a["rdata"]] if a.get("rdata") is not None else []


def main():
    if len(sys.argv) != 3:
        sys.exit("usage: suricata-report.py <pcap> <out dir>")
    pcap, out = sys.argv[1], sys.argv[2]
    os.makedirs(out, exist_ok=True)
    errors = []
    run_suricata(pcap, out, errors)

    alerts, dns, http, tls = [], {}, {}, {}
    for ev in events(os.path.join(out, "eve.json"), errors):
        kind = ev.get("event_type")
        if kind == "alert":
            alert = ev.get("alert") or {}
            alerts.append({
                "ts": ev.get("timestamp"),
                "signature": alert.get("signature"),
                "signature_id": alert.get("signature_id"),
                "category": alert.get("category"),
                "severity": alert.get("severity"),
                "src_ip": ev.get("src_ip"),
                "src_port": ev.get("src_port"),
                "dest_ip": ev.get("dest_ip"),
                "dest_port": ev.get("dest_port"),
                "proto": ev.get("proto"),
                "app_proto": ev.get("app_proto"),
            })
        elif kind == "dns":
            for rrname, rrtype, answers in dns_records(ev.get("dns") or {}):
                if not rrname:
                    continue
                row = dns.setdefault((rrname, rrtype), {"rrname": rrname, "rrtype": rrtype, "answers": []})
                row["answers"].extend(a for a in answers if a not in row["answers"])
        elif kind == "http":
            h = ev.get("http") or {}
            row = {k: h.get(k) for k in ("hostname", "url", "http_method", "status", "http_user_agent")}
            http.setdefault(tuple(row.values()), row)
        elif kind == "tls":
            t = ev.get("tls") or {}
            row = {"sni": t.get("sni"), "version": t.get("version"),
                   "ja3": (t.get("ja3") or {}).get("hash")}
            tls.setdefault(tuple(row.values()), row)

    alerts.sort(key=lambda a: a["ts"] or "")
    doc = {
        "suricata_version": suricata_version(),
        "rules_date": read_text(RULES_DATE),
        "alert_count": len(alerts),
        "alerts": alerts[:MAX_ALERTS],
        "dns": list(dns.values())[:MAX_ROWS],
        "http": list(http.values())[:MAX_ROWS],
        "tls": list(tls.values())[:MAX_ROWS],
        "errors": errors,
    }
    json.dump(doc, sys.stdout, ensure_ascii=False)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
