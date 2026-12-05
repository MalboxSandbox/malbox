#!/usr/bin/env python3
"""email-report: parse an e-mail with eml_parser and print one JSON document.

Usage: email-report <message.eml> <out dir>

The document holds every header field in order, the addresses, the received
hops (with the delay between them), the parsed authentication results, the
text parts with the indicators found in them, the attachments (written to
<out dir>/attachments/) and heuristics on top of that.
"""

from __future__ import annotations

import datetime as dt
import email
import email.policy
import email.utils
import hashlib
import ipaddress
import json
import os
import re
import sys
import typing

import eml_parser
from eml_parser.decode import decode_field

# Text shown per text part; the full size is reported next to it.
BODY_PREVIEW_CHARS = 16384
# To + Cc + Bcc above this count is flagged.
MANY_RECIPIENTS = 10
MAX_NAME = 120

EXECUTABLE_EXT = {
    'exe', 'dll', 'scr', 'com', 'pif', 'cpl', 'msi', 'msp', 'msc', 'bat', 'cmd', 'vbs', 'vbe', 'js', 'jse', 'wsf',
    'wsh', 'ps1', 'psm1', 'hta', 'jar', 'lnk', 'reg', 'sys', 'drv', 'ocx', 'gadget', 'application', 'appref-ms',
    'iqy', 'slk', 'sct', 'chm', 'inf', 'apk', 'elf', 'so', 'dmg', 'pkg', 'app', 'sh', 'url', 'xll', 'xlam', 'ppam',
}
ARCHIVE_EXT = {
    'zip', 'rar', '7z', 'gz', 'tgz', 'bz2', 'tbz2', 'xz', 'txz', 'tar', 'cab', 'arj', 'lzh', 'lha', 'ace', 'z',
    'iso', 'img', 'vhd', 'vhdx', 'udf', 'zst', 'zipx', 'r00', 'r01', 'uue', 'xxe',
}
EXECUTABLE_MIME = re.compile(
    r'(portable-executable|x-dosexec|x-msdownload|x-executable|x-sharedlib|x-mach-binary|x-elf|x-msi|'
    r'x-ms-shortcut|java-archive|x-sh\b|x-bat|hta)',
    re.I,
)
ARCHIVE_MIME = re.compile(
    r'(zip|x-rar|x-7z|gzip|x-bzip|x-xz|x-tar|vnd\.ms-cab|x-iso9660|x-lzh|x-arj|x-ace|zstd)', re.I
)
AUTH_FAIL = {'fail', 'softfail', 'permerror', 'temperror', 'hardfail'}
ADDRESS_FIELDS = ('from', 'sender', 'reply-to', 'return-path', 'to', 'cc', 'bcc', 'delivered-to')


def warn(warnings: list[str], text: str) -> None:
    warnings.append(text)


def sanitise(name: str | None, fallback: str) -> str:
    """A safe file name: last path component, no control or odd characters."""
    base = re.split(r'[\\/]', name or '')[-1]
    base = re.sub(r'[^A-Za-z0-9._ -]', '_', base).strip(' .')
    base = re.sub(r'\s+', '_', base)
    if not base:
        base = fallback
    if len(base) > MAX_NAME:
        stem, dot, ext = base.rpartition('.')
        base = (stem[: MAX_NAME - len(ext) - 1] + '.' + ext) if dot and len(ext) < 16 else base[:MAX_NAME]
    return base


def unfold(value: str) -> str:
    return re.sub(r'\r?\n(?=[ \t])', '', value).strip()


def decoded(value: str) -> str:
    try:
        return decode_field(unfold(value))
    except Exception:  # noqa: BLE001 - keep the raw value of fields the decoder cannot handle
        return unfold(value)


def domain_of(address: str | None) -> str | None:
    if not address or '@' not in address:
        return None
    return address.rsplit('@', 1)[1].strip().strip('>').lower() or None


def org_domain(domain: str | None, psl: typing.Any) -> str | None:
    if not domain:
        return None
    try:
        return psl.privatesuffix(domain) or domain
    except Exception:  # noqa: BLE001
        return domain


def parse_addresses(values: list[str]) -> list[dict[str, str]]:
    out = []
    for name, addr in email.utils.getaddresses(values):
        if not name and not addr:
            continue
        out.append({'name': name, 'address': addr.lower()})
    return out


def parse_date(text: str | None) -> dt.datetime | None:
    if not text:
        return None
    try:
        value = email.utils.parsedate_to_datetime(text)
    except (TypeError, ValueError, IndexError):
        return None
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=dt.UTC)
    return value


def iso(value: dt.datetime | None) -> str | None:
    return value.astimezone(dt.UTC).isoformat() if value else None


def ip_version(text: str) -> int | None:
    try:
        return ipaddress.ip_address(text.split('%', 1)[0]).version
    except ValueError:
        return None


def strip_comments(text: str) -> str:
    out, depth, quoted = [], 0, False
    for ch in text:
        if ch == '"' and depth == 0:
            quoted = not quoted
        if not quoted and ch == '(':
            depth += 1
            continue
        if not quoted and ch == ')' and depth:
            depth -= 1
            continue
        if depth == 0:
            out.append(ch)
    return ''.join(out)


AR_RESULT = re.compile(r'^\s*([A-Za-z0-9_.-]+)\s*=\s*([A-Za-z0-9_-]+)\s*(.*)$', re.S)
AR_PROP = re.compile(r'([A-Za-z0-9_-]+\.[A-Za-z0-9_.-]+)\s*=\s*("[^"]*"|[^\s;]+)')
TAG = re.compile(r'\s*([A-Za-z0-9_-]+)\s*=\s*([^;]*)')


def parse_authentication_results(source: str, value: str) -> list[dict[str, typing.Any]]:
    """`Authentication-Results` (RFC 8601): one entry per method."""
    parts = strip_comments(value).split(';')
    authserv = parts[0].strip().split()[0] if parts and parts[0].strip() else ''
    out = []
    for part in parts[1:]:
        match = AR_RESULT.match(part)
        if not match:
            continue
        method, result, rest = match.groups()
        props = {k: v.strip('"') for k, v in AR_PROP.findall(rest)}
        domain = (
            props.get('header.d') or props.get('header.from') or props.get('smtp.mailfrom') or props.get('smtp.helo')
        )
        if domain and '@' in domain:
            domain = domain_of(domain)
        out.append({
            'source': source,
            'authserv_id': authserv,
            'method': method.lower(),
            'result': result.lower(),
            'domain': (domain or '').lower(),
            'properties': props,
        })
    return out


def parse_received_spf(value: str) -> dict[str, typing.Any]:
    """`Received-SPF` (RFC 7208 9.1): result, comment and key=value pairs."""
    text = value.strip()
    result = (text.split(None, 1) or [''])[0].lower()
    comment = ''
    match = re.search(r'\(([^)]*)\)', text)
    if match:
        comment = match.group(1).strip()
    props = {k.lower(): v.strip().strip('"') for k, v in TAG.findall(strip_comments(text)[len(result):])}
    domain = props.get('envelope-from') or props.get('mailfrom') or props.get('helo') or ''
    if '@' in domain:
        domain = domain_of(domain) or ''
    return {
        'source': 'Received-SPF',
        'authserv_id': props.get('receiver', ''),
        'method': 'spf',
        'result': result,
        'domain': domain.lower(),
        'comment': comment,
        'properties': props,
    }


def parse_dkim_signature(value: str) -> dict[str, str]:
    tags = {k.lower(): re.sub(r'\s+', '', v) for k, v in TAG.findall(value)}
    out = {k: tags[k] for k in ('v', 'a', 'c', 'd', 's', 'i', 'q', 'l', 't', 'x') if k in tags}
    out['headers'] = tags.get('h', '')
    out['body_hash'] = tags.get('bh', '')
    return out


def parse_received(entries: list[dict[str, typing.Any]]) -> list[dict[str, typing.Any]]:
    """eml_parser's received list (newest first) as hops from origin to recipient with delays."""
    hops = []
    for entry in reversed(entries):
        from_ = [str(x) for x in entry.get('from', [])]
        ips = [x for x in from_ if ip_version(x)]
        hosts = [x for x in from_ if not ip_version(x)]
        hops.append({
            'from': hosts,
            'from_ip': ips,
            'by': [str(x) for x in entry.get('by', [])],
            'with': entry.get('with', '') or '',
            'for': [str(x) for x in entry.get('for', [])],
            'id': entry.get('id', '') or '',
            'date': entry.get('date'),
            'src': entry.get('src', ''),
            'warning': entry.get('warning', []),
        })
    previous = None
    for number, hop in enumerate(hops, 1):
        hop['hop'] = number
        when = dt.datetime.fromisoformat(hop['date']) if isinstance(hop['date'], str) else hop['date']
        hop['date'] = iso(when)
        hop['delay_seconds'] = int((when - previous).total_seconds()) if when and previous else None
        if when:
            previous = when
    return hops


def file_type_flags(ext: str, mime: str, filename: str) -> dict[str, bool]:
    return {
        'executable': ext in EXECUTABLE_EXT or bool(EXECUTABLE_MIME.search(mime)),
        'archive': ext in ARCHIVE_EXT or bool(ARCHIVE_MIME.search(mime)),
        'double_extension': bool(
            re.search(r'\.[A-Za-z0-9]{2,5}[\s._-]*\.([A-Za-z0-9]{2,5})$', filename)
            and (ext in EXECUTABLE_EXT or ext in ARCHIVE_EXT)
        ),
    }


def main() -> int:  # noqa: C901, PLR0912, PLR0915 - one linear report builder
    if len(sys.argv) != 3:
        print('usage: email-report <message.eml> <out dir>', file=sys.stderr)
        return 2
    sample, out_dir = sys.argv[1], sys.argv[2]
    try:
        with open(sample, 'rb') as fh:
            data = fh.read()
    except OSError as e:
        print(f'email-report: cannot read {sample}: {e}', file=sys.stderr)
        return 1

    warnings: list[str] = []
    parts: dict[tuple[str, str], bytes] = {}

    def hook(part: eml_parser.parser.PartData) -> None:
        parts.setdefault((part.kind, part.sha256), part.data)

    # ignore_bad_start: mbox exports start with a `From ` line in front of the header fields.
    parser = eml_parser.EmlParser(
        include_raw_body=True, include_attachment_data=False, ignore_bad_start=True, part_hook=hook
    )
    try:
        parsed = parser.decode_email_bytes(data)
    except Exception as e:  # noqa: BLE001
        print(f'email-report: eml_parser cannot parse the message: {type(e).__name__}: {e}', file=sys.stderr)
        return 1

    from publicsuffixlist import PublicSuffixList

    psl = PublicSuffixList()
    msg = email.message_from_bytes(data, policy=email.policy.compat32)
    head = parsed.get('header', {})

    # Every header field, in order, unfolded and decoded.
    headers = []
    by_name: dict[str, list[str]] = {}
    for name, value in msg.items():
        raw = value if isinstance(value, str) else str(value)
        text = decoded(raw)
        headers.append({'index': len(headers) + 1, 'name': name, 'value': text})
        by_name.setdefault(name.lower(), []).append(text)

    def first(name: str) -> str:
        return (by_name.get(name) or [''])[0]

    addresses = {name: parse_addresses(by_name.get(name, [])) for name in ADDRESS_FIELDS}
    from_addr = (addresses['from'] or [{}])[0].get('address') or (head.get('from') or '').lower()
    if from_addr in ('<>', '""'):
        from_addr = ''
    from_name = (addresses['from'] or [{}])[0].get('name', '')
    from_domain = domain_of(from_addr)

    # Authentication.
    auth: list[dict[str, typing.Any]] = []
    for name, source in (('authentication-results', 'Authentication-Results'),
                         ('arc-authentication-results', 'ARC-Authentication-Results')):
        for value in by_name.get(name, []):
            if source.startswith('ARC'):
                value = re.sub(r'^\s*i\s*=\s*\d+\s*;', '', value)
            try:
                auth.extend(parse_authentication_results(source, value))
            except Exception as e:  # noqa: BLE001
                warn(warnings, f'cannot parse {source}: {e}')
    for value in by_name.get('received-spf', []):
        auth.append(parse_received_spf(value))
    dkim = [parse_dkim_signature(v) for v in by_name.get('dkim-signature', [])]
    summary: dict[str, list[str]] = {k: sorted(set(map(str, v))) for k, v in head.get('authentication', {}).items()}
    for entry in auth:
        summary.setdefault(entry['method'], [])
        if entry['result'] not in summary[entry['method']]:
            summary[entry['method']].append(entry['result'])
    authentication = {
        'summary': summary,
        'results': auth,
        'dkim_signatures': dkim,
        'arc_seals': len(by_name.get('arc-seal', [])),
    }

    # Received hops.
    hops = parse_received(head.get('received', []))
    received_ips = sorted({str(x) for x in head.get('received_ip', [])})

    # Text parts.
    bodies = []
    for index, body in enumerate(parsed.get('body', []), 1):
        ctype_header = (body.get('content_header', {}).get('content-type') or [''])[0]
        charset_match = re.search(r'charset\s*=\s*"?([^";\s]+)', ctype_header, re.I)
        content = body.get('content', '') or ''
        raw = parts.get(('body', body.get('hash', '')))
        bodies.append({
            'index': index,
            'content_type': body.get('content_type', ''),
            'charset': charset_match.group(1).lower() if charset_match else '',
            'transfer_encoding': (body.get('content_header', {}).get('content-transfer-encoding') or [''])[0],
            'disposition': (body.get('content_header', {}).get('content-disposition') or [''])[0],
            'sha256': body.get('hash', ''),
            'size': len(raw) if raw is not None else len(content.encode('utf-8', 'surrogatepass')),
            'chars': len(content),
            'truncated': len(content) > BODY_PREVIEW_CHARS,
            'content': content[:BODY_PREVIEW_CHARS],
            'urls': list(body.get('uri', [])) + list(body.get('uri_noscheme', [])),
            'unc': list(body.get('unc', [])),
            'emails': list(body.get('email', [])),
            'domains': list(body.get('domain', [])),
            'ips': list(body.get('ip', [])),
        })

    # Attachments, written below {out}/attachments.
    att_dir = os.path.join(out_dir, 'attachments')
    attachments = []
    used: set[str] = set()
    for index, att in enumerate(parsed.get('attachment', []), 1):
        hashes = att.get('hash', {})
        sha256 = hashes.get('sha256', '')
        filename = att.get('filename') or ''
        ext = (att.get('extension') or '').lower()
        mime_short = att.get('mime_type_short') or ''
        headers_ = att.get('content_header', {})
        flags = file_type_flags(ext, mime_short, filename)
        if 'filename-double-extension' in att.get('anomaly', []):
            flags['double_extension'] = True
        name = sanitise(filename, sha256 or f'attachment-{index}')
        stem, dot, suffix = name.rpartition('.')
        candidate, n = name, 1
        while candidate.lower() in used:
            n += 1
            candidate = f'{stem}_{n}.{suffix}' if dot and stem else f'{name}_{n}'
        used.add(candidate.lower())
        written = None
        content = parts.get(('attachment', sha256))
        if content is None:
            warn(warnings, f'attachment {index} ({filename or "unnamed"}): content not available, not written')
        else:
            try:
                os.makedirs(att_dir, exist_ok=True)
                with open(os.path.join(att_dir, candidate), 'xb') as fh:
                    fh.write(content)
                written = candidate
            except OSError as e:
                warn(warnings, f'attachment {index} ({filename or "unnamed"}): cannot write: {e}')
        attachments.append({
            'index': index,
            'filename': filename,
            'saved_as': written,
            'size': att.get('size', 0),
            'extension': ext,
            'mime_type': att.get('mime_type') or '',
            'mime_type_short': mime_short,
            'content_type': (headers_.get('content-type') or [''])[0],
            'content_disposition': (headers_.get('content-disposition') or [''])[0],
            'content_id': (headers_.get('content-id') or [''])[0],
            'md5': hashes.get('md5', ''),
            'sha1': hashes.get('sha1', ''),
            'sha256': sha256,
            'sha512': hashes.get('sha512', ''),
            'anomalies': list(att.get('anomaly', [])),
            **flags,
        })

    # Heuristics.
    heuristics: list[dict[str, str]] = []

    def flag(hid: str, severity: str, text: str) -> None:
        heuristics.append({'id': hid, 'severity': severity, 'description': text})

    from_org = org_domain(from_domain, psl)
    for field, hid in (('reply-to', 'reply-to-mismatch'), ('return-path', 'return-path-mismatch'),
                       ('sender', 'sender-mismatch')):
        others = sorted({d for a in addresses[field] if (d := domain_of(a['address']))})
        mismatched = [d for d in others if from_org and org_domain(d, psl) != from_org]
        if mismatched:
            flag(hid, 'warn' if field != 'sender' else 'info',
                 f'{field.title()} domain {", ".join(mismatched)} differs from From domain {from_domain}')
    for entry in addresses['from']:
        # Domains named in the display name ("service@paypal.com" <x@evil.example>); bare tokens only count
        # with a known public suffix, so "MR.DOUGLAS" is no domain.
        candidates = re.findall(r'[\w.+-]+@([\w-]+(?:\.[\w-]+)+)', entry['name'])
        candidates += re.findall(r'\b((?:[a-z0-9-]+\.)+[a-z]{2,})\b', entry['name'].lower())
        claimed = {c.lower() for c in candidates if psl.publicsuffix(c.lower(), accept_unknown=False)}
        own = org_domain(domain_of(entry['address']), psl)
        bad = sorted(c for c in claimed if org_domain(c, psl) != own)
        if bad:
            flag('display-name-spoofing', 'warn',
                 f'From display name "{entry["name"]}" names {", ".join(bad)} but the address is {entry["address"]}')
    if len(addresses['from']) > 1:
        flag('multiple-from', 'warn', f'{len(addresses["from"])} From addresses')
    failed = sorted({f'{e["method"]}={e["result"]}' for e in auth
                     if e['method'] in ('spf', 'dkim', 'dmarc') and e['result'] in AUTH_FAIL})
    for method, results in head.get('authentication', {}).items():
        if method in ('spf', 'dkim', 'dmarc'):
            failed = sorted(set(failed) | {f'{method}={r}' for r in results if str(r).lower() in AUTH_FAIL})
    for method in ('spf', 'dkim', 'dmarc'):
        hits = [f for f in failed if f.startswith(method + '=')]
        if hits:
            flag(f'{method}-fail', 'error' if method == 'dmarc' or 'fail' in [h.split('=')[1] for h in hits]
                 else 'warn', f'{method.upper()} did not pass: {", ".join(hits)}')
    for att in attachments:
        label = att['filename'] or att['saved_as'] or f'#{att["index"]}'
        if att['executable']:
            flag('executable-attachment', 'error', f'Executable attachment {label} ({att["mime_type_short"] or att["extension"]})')
        if att['double_extension']:
            flag('double-extension', 'error', f'Attachment {label} has a double extension')
        if att['archive']:
            flag('archive-attachment', 'warn', f'Archive attachment {label} ({att["mime_type_short"] or att["extension"]})')
        for anomaly in att['anomalies']:
            if anomaly != 'filename-double-extension':
                flag(f'attachment-{anomaly}', 'warn', f'Attachment {label}: {anomaly}')
    recipients = len(addresses['to']) + len(addresses['cc']) + len(addresses['bcc'])
    if recipients > MANY_RECIPIENTS:
        flag('many-recipients', 'info', f'{recipients} recipients in To/Cc/Bcc')
    if not by_name.get('message-id'):
        flag('missing-message-id', 'info', 'No Message-ID header')
    if not by_name.get('date'):
        flag('missing-date', 'info', 'No Date header')
    negative = [h['hop'] for h in hops if h['delay_seconds'] is not None and h['delay_seconds'] < -300]
    if negative:
        flag('received-time-travel', 'info',
             f'Received hop(s) {", ".join(map(str, negative))} are dated before the previous hop')
    for defect in head.get('defect', []):
        flag('mime-defect', 'info', f'MIME defect: {defect}')

    date_header = first('date')
    date_value = parse_date(date_header)
    doc = {
        'tool': 'eml_parser',
        'version': getattr(eml_parser, '__version__', '') or _dist_version(),
        'size': len(data),
        'sha256': hashlib.sha256(data).hexdigest(),
        'subject': head.get('subject', '') or first('subject'),
        'from': from_addr,
        'from_name': from_name,
        'date': iso(date_value) if date_value else (date_header or None),
        'message_id': first('message-id'),
        'in_reply_to': first('in-reply-to'),
        'x_mailer': first('x-mailer'),
        'user_agent': first('user-agent'),
        'x_originating_ip': first('x-originating-ip').strip('[] '),
        'addresses': addresses,
        'headers': headers,
        'received': hops,
        'received_ips': received_ips,
        'received_domains': sorted({str(x) for x in head.get('received_domain', [])}),
        'received_for': sorted({str(x) for x in head.get('received_foremail', [])}),
        'authentication': authentication,
        'bodies': bodies,
        'attachments': attachments,
        'heuristics': heuristics,
        'defects': [str(d) for d in head.get('defect', [])],
        'warnings': warnings,
    }
    json.dump(doc, sys.stdout, ensure_ascii=False, default=str)
    sys.stdout.write('\n')
    return 0


def _dist_version() -> str:
    from importlib.metadata import version

    return version('eml_parser')


if __name__ == '__main__':
    code = main()
    sys.stdout.flush()
    # Skip interpreter teardown: file-magic's detector __del__ raises during it and spams stderr.
    os._exit(code)
