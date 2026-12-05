#!/usr/bin/env python3
"""upx-unpack: detect UPX packing, unpack with `upx -d`, print one JSON document.

Usage: upx-unpack <sample> <out dir>

Runs `upx -l`, `upx --fileinfo` and `upx -t` on the sample and, unless UPX
says it is not packed, `upx -d -o <out dir>/unpacked/<name>`. Independently of
UPX it looks for UPX markers in the file (the `UPX!` pack header magic, the
UPX0/UPX1/UPX2 PE section names, the `$Info: ... UPX` banner): a file with
markers that UPX refuses to unpack likely had its headers tampered with, the
classic anti-unpacking trick.
"""

from __future__ import annotations

import hashlib
import os
import re
import struct
import subprocess
import sys
import json

UPX = '/usr/local/bin/upx'
TIMEOUT = 240
MAX_NAME = 120
METHODS = {
    2: 'NRV2B_LE32', 3: 'NRV2B_8', 4: 'NRV2B_LE16', 5: 'NRV2D_LE32', 6: 'NRV2D_8', 7: 'NRV2D_LE16',
    8: 'NRV2E_LE32', 9: 'NRV2E_8', 10: 'NRV2E_LE16', 11: 'CL1B_LE32', 12: 'CL1B_8', 13: 'CL1B_LE16',
    14: 'LZMA', 15: 'DEFLATE', 16: 'ZSTD',
}
LIST_ROW = re.compile(r'^\s*(\d+)\s+->\s+(\d+)\s+([\d.]+)%\s+(\S+)\s+(.+?)\s*$')
FILEINFO_HEAD = re.compile(r'^.*\[([^,\]]+),\s*([^\]]+)\]\s*$')
FILEINFO_BODY = re.compile(
    r'(\d+) bytes, compressed by UPX (\d+), method (\d+), level (\d+)(?:, filter (0x[0-9a-fA-F]+)/(0x[0-9a-fA-F]+))?'
)
MESSAGE = re.compile(r'^upx: .*?: (\w+Exception): (.*)$')
BANNER = re.compile(rb'\$Info: This file is packed with the UPX executable packer[^\x00\r\n]*')
ID_STRING = re.compile(rb'\$Id: UPX [^\x00$]*\$')


def run(args: list[str]) -> dict:
    try:
        proc = subprocess.run([UPX, '--no-color', *args], capture_output=True, text=True, errors='replace',
                              timeout=TIMEOUT, check=False)
    except subprocess.TimeoutExpired:
        return {'exit_code': None, 'stdout': '', 'stderr': f'timed out after {TIMEOUT} s', 'messages': []}
    messages = []
    for line in (proc.stdout + '\n' + proc.stderr).splitlines():
        match = MESSAGE.match(line.strip())
        if match:
            messages.append({'exception': match.group(1), 'message': match.group(2).strip()})
    return {'exit_code': proc.returncode, 'stdout': proc.stdout, 'stderr': proc.stderr, 'messages': messages}


def sanitise(name: str) -> str:
    base = re.sub(r'[^A-Za-z0-9._-]', '_', os.path.basename(name)).strip('.') or 'sample'
    return base[:MAX_NAME]


def pe_sections(data: bytes) -> list[str]:
    """Section names of a PE file, empty for anything else."""
    try:
        if data[:2] != b'MZ':
            return []
        pe = struct.unpack_from('<I', data, 0x3C)[0]
        if data[pe:pe + 4] != b'PE\0\0':
            return []
        count = struct.unpack_from('<H', data, pe + 6)[0]
        opt_size = struct.unpack_from('<H', data, pe + 20)[0]
        table = pe + 24 + opt_size
        return [data[table + 40 * i: table + 40 * i + 8].rstrip(b'\0').decode('latin-1') for i in range(min(count, 96))]
    except struct.error:
        return []


def markers(data: bytes) -> list[dict]:
    found = []
    offsets = [m.start() for m in re.finditer(rb'UPX!', data)]
    if offsets:
        found.append({'marker': 'UPX! magic', 'detail': ', '.join(hex(o) for o in offsets[:8])})
    names = [n for n in pe_sections(data) if re.fullmatch(r'(UPX\d|\.upx\d?|UPX!?)', n, re.I)]
    if names:
        found.append({'marker': 'UPX section names', 'detail': ', '.join(names)})
    banner = BANNER.search(data)
    if banner:
        found.append({'marker': '$Info banner', 'detail': banner.group(0).decode('latin-1').strip()})
    ident = ID_STRING.search(data)
    if ident:
        found.append({'marker': '$Id string', 'detail': ident.group(0).decode('latin-1').strip()})
    return found


def main() -> int:  # noqa: PLR0912, PLR0915 - one linear report builder
    if len(sys.argv) != 3:
        print('usage: upx-unpack <sample> <out dir>', file=sys.stderr)
        return 2
    sample, out_dir = sys.argv[1], sys.argv[2]
    try:
        with open(sample, 'rb') as fh:
            data = fh.read()
    except OSError as e:
        print(f'upx-unpack: cannot read {sample}: {e}', file=sys.stderr)
        return 1

    version_run = run(['--version'])
    if version_run['exit_code'] != 0:
        print(f'upx-unpack: cannot run upx: {version_run["stderr"].strip()}', file=sys.stderr)
        return 1
    version = (version_run['stdout'].split() + ['', ''])[1]

    warnings: list[str] = []
    doc: dict = {
        'tool': 'upx',
        'version': version,
        'file_name': os.path.basename(sample),
        'size': len(data),
        'sha256': hashlib.sha256(data).hexdigest(),
        'packed': False,
        'format': '',
        'uncompressed_size': None,
        'compressed_size': None,
        'ratio_percent': None,
        'arch': '',
        'upx_format_version': None,
        'method': None,
        'method_name': '',
        'level': None,
        'filter': '',
        'tested': None,
        'unpack_attempted': False,
        'unpacked': False,
        'unpacked_name': None,
        'unpacked_size': None,
        'unpacked_sha256': None,
        'not_packed': False,
        'tampered': False,
        'markers': markers(data),
        'messages': [],
        'warnings': warnings,
    }

    listing = run(['-l', sample])
    for line in listing['stdout'].splitlines():
        match = LIST_ROW.match(line)
        if match:
            doc['packed'] = True
            doc['uncompressed_size'] = int(match.group(1))
            doc['compressed_size'] = int(match.group(2))
            doc['ratio_percent'] = float(match.group(3))
            doc['format'] = match.group(4)
            break

    if doc['packed']:
        info = run(['--fileinfo', sample])
        for line in info['stdout'].splitlines():
            if head := FILEINFO_HEAD.match(line):
                doc['arch'] = head.group(1).strip()
            if body := FILEINFO_BODY.search(line):
                doc['upx_format_version'] = int(body.group(2))
                doc['method'] = int(body.group(3))
                doc['method_name'] = METHODS.get(doc['method'], f'unknown ({doc["method"]})')
                doc['level'] = int(body.group(4))
                if body.group(5):
                    doc['filter'] = f'{body.group(5)}/{body.group(6)}'
        test = run(['-t', sample])
        doc['tested'] = test['exit_code'] == 0
        runs = [('list', listing), ('fileinfo', info), ('test', test)]
    else:
        runs = [('list', listing)]

    doc['not_packed'] = any(m['exception'] == 'NotPackedException' for m in listing['messages'])
    if not doc['not_packed'] and listing['exit_code'] is not None:
        doc['unpack_attempted'] = True
        unpack_dir = os.path.join(out_dir, 'unpacked')
        name = sanitise(sample)
        target = os.path.join(unpack_dir, name)
        os.makedirs(unpack_dir, exist_ok=True)
        unpack = run(['-d', '-o', target, sample])
        runs.append(('unpack', unpack))
        if unpack['exit_code'] == 0 and os.path.isfile(target):
            with open(target, 'rb') as fh:
                unpacked = fh.read()
            doc['unpacked'] = True
            doc['unpacked_name'] = name
            doc['unpacked_size'] = len(unpacked)
            doc['unpacked_sha256'] = hashlib.sha256(unpacked).hexdigest()
        else:
            if os.path.exists(target):
                os.remove(target)
            if not os.listdir(unpack_dir):
                os.rmdir(unpack_dir)
            if unpack['exit_code'] is None:
                warnings.append(f'upx -d: {unpack["stderr"]}')

    seen = set()
    for step, result in runs:
        for message in result['messages']:
            key = (message['exception'], message['message'])
            if key not in seen:
                seen.add(key)
                doc['messages'].append({'step': step, **message})
        if result['exit_code'] is None:
            warnings.append(f'upx {step}: {result["stderr"]}')

    cant_unpack = any(m['exception'] == 'CantUnpackException' for m in doc['messages'])
    # Tampered: UPX refuses the file as modified, or the file carries UPX markers yet UPX cannot unpack it
    # (zeroed/altered `UPX!` pack headers make UPX report "not packed").
    doc['tampered'] = not doc['unpacked'] and (cant_unpack or bool(doc['markers']))
    json.dump(doc, sys.stdout)
    sys.stdout.write('\n')
    return 0


if __name__ == '__main__':
    sys.exit(main())
