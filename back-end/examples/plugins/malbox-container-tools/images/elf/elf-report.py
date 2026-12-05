#!/usr/bin/env python3
"""ELF structure report for malbox-container-tools (Assemblyline "ELF" service equivalent).

Usage: elf-report <sample>

Parses the sample with LIEF and prints one JSON document on stdout: hashes, header,
program headers, sections, dynamic table, symbols, notes, relocations, security
features, packer hints and heuristic anomalies. Exits non-zero only when the file is
not an ELF LIEF can parse at all; partial problems are listed in `warnings`.

Raw byte excerpts (base64, standard alphabet; offsets are "0x…" file offsets):
  entry_point_bytes: {address, offset, size, bytes_b64} — first 128 file bytes at
      the entry point; null when no PT_LOAD segment maps it to file data.
  overlay_bytes: {offset, size, bytes_b64} — first 256 bytes of the overlay; null
      when there is no overlay.
"""

import base64
import collections
import hashlib
import json
import math
import os
import re
import struct
import sys

import lief
from lief import ELF

# Per-table row cap so a pathological symbol table cannot blow up the report;
# truncation is recorded in `warnings` and the `*_total` counts stay exact.
MAX_SYMBOLS = 50000
MAX_NOTE_HEX = 256
HIGH_ENTROPY = 7.2
HIGH_ENTROPY_MIN_SIZE = 512

SHN_UNDEF = 0
SHN_ABS = 0xFFF1
SHN_COMMON = 0xFFF2

PF_X, PF_W, PF_R = 1, 2, 4

SHF_FLAG_LETTERS = [
    (0x1, "W"), (0x2, "A"), (0x4, "X"), (0x10, "M"), (0x20, "S"), (0x40, "I"),
    (0x80, "L"), (0x100, "O"), (0x200, "G"), (0x400, "T"), (0x800, "C"),
    (0x80000000, "E"),
]

DF_TEXTREL, DF_BIND_NOW = 0x4, 0x8
DF_1_NOW, DF_1_PIE = 0x1, 0x08000000

CANARY_SYMBOLS = {"__stack_chk_fail", "__stack_chk_guard", "__stack_chk_fail_local",
                  "__intel_security_cookie"}
FORTIFY_RE = re.compile(r"^__\w+_chk$")
UPX_SECTION_NAMES = {"UPX0", "UPX1", "UPX2", "UPX3", ".upx", "upx0", "upx1"}
STD_INTERP_RE = re.compile(
    r"^(/usr)?/lib(32|64|x32)?/(ld-linux[\w.-]*\.so[\w.]*|ld[\w.-]*\.so[\w.]*|ld-musl-[\w.-]+\.so\.1)$"
    r"|^/system/bin/linker(64)?$|^/libexec/ld-elf\.so\.1$|^/usr/libexec/ld\.so$"
)

# UPX PackHeader `format` and `method` codes (upx/src/conf.h), ELF-relevant subset.
UPX_FORMATS = {
    10: "linux/i386", 12: "linux/elf386", 14: "linux/sh386", 15: "vmlinuz/i386",
    16: "bvmlinuz/i386", 19: "vmlinux/i386", 20: "linux/elfi386", 22: "linux/amd64",
    23: "linux/arm", 25: "bsd/elf386", 27: "vmlinux/amd64", 28: "vmlinux/arm",
    30: "linux/mipsel", 31: "vmlinuz/arm", 39: "linux/ppc64le", 40: "vmlinux/ppc64le",
    42: "linux/arm64", 132: "linux/ppc32", 133: "linux/armeb", 135: "vmlinux/armeb",
    136: "vmlinux/ppc32", 137: "linux/mips", 140: "linux/ppc64", 141: "vmlinux/ppc64",
}
UPX_METHODS = {
    2: "NRV2B_LE32", 3: "NRV2B_8", 4: "NRV2B_LE16", 5: "NRV2D_LE32", 6: "NRV2D_8",
    7: "NRV2D_LE16", 8: "NRV2E_LE32", 9: "NRV2E_8", 10: "NRV2E_LE16", 14: "LZMA",
    15: "DEFLATE", 16: "ZSTD",
}

warnings = []


def warn(msg):
    warnings.append(msg)


def hx(value):
    return None if value is None else "0x%x" % value


def excerpt(data, offset, limit):
    """The first `limit` bytes of data[offset:] as a JSON byte excerpt."""
    chunk = data[offset:offset + limit]
    return {"offset": hx(offset), "size": len(chunk),
            "bytes_b64": base64.b64encode(chunk).decode("ascii")}


def entry_point_bytes(entry, segments, data):
    """First 128 file bytes at the entry point, when a PT_LOAD segment maps it."""
    for s in segments:
        va = int(s["virtual_address"], 16)
        if s["type"] == "LOAD" and va <= entry < va + s["file_size"]:
            off = int(s["offset"], 16)
            offset = off + entry - va
            if offset >= len(data):
                return None
            return {"address": hx(entry)} | excerpt(data[:off + s["file_size"]], offset, 128)
    return None


def ename(value, *prefixes):
    """Enum member name without LIEF's prefixes/suffixes; hex for unknown values."""
    try:
        name = value.name
    except Exception:  # noqa: BLE001 - LIEF raises for values outside its enum
        return hx(int(value))
    for p in prefixes:
        if name.startswith(p):
            name = name[len(p):]
    return name.rstrip("_")


def entropy(data):
    n = len(data)
    if n == 0:
        return 0.0
    ent = 0.0
    for i in range(256):
        c = data.count(i)
        if c:
            p = c / n
            ent -= p * math.log2(p)
    return round(ent, 4)


def guard(label, fn, default=None):
    try:
        return fn()
    except Exception as e:  # noqa: BLE001 - malformed input must not abort the report
        warn(f"{label}: {e}")
        return default


def rwx(flags):
    return ("R" if flags & PF_R else "-") + ("W" if flags & PF_W else "-") + ("X" if flags & PF_X else "-")


def shf_letters(flags):
    return "".join(letter for bit, letter in SHF_FLAG_LETTERS if flags & bit)


def printable(data):
    text = data.rstrip(b"\x00")
    if text and all(32 <= b < 127 or b in (9, 10, 13) for b in text):
        return text.decode("ascii")
    return None


# ---------------------------------------------------------------------------


def header_doc(h):
    return {
        "class": ename(h.identity_class),
        "endianness": {"LSB": "little", "MSB": "big"}.get(ename(h.identity_data), ename(h.identity_data)),
        "os_abi": ename(h.identity_os_abi),
        "abi_version": h.identity_abi_version,
        "identity_version": ename(h.identity_version),
        "file_type": ename(h.file_type),
        "machine": ename(h.machine_type),
        "object_file_version": ename(h.object_file_version),
        "entry_point": hx(h.entrypoint),
        "flags": hx(h.processor_flag),
        "flags_list": [ename(f) for f in h.flags_list],
        "header_size": h.header_size,
        "program_header_offset": hx(h.program_header_offset),
        "program_header_entry_size": h.program_header_size,
        "program_header_count": h.numberof_segments,
        "section_header_offset": hx(h.section_header_offset),
        "section_header_entry_size": h.section_header_size,
        "section_header_count": h.numberof_sections,
        "section_name_table_index": h.section_name_table_idx,
    }


def segment_docs(binary, data):
    docs = []
    for i, seg in enumerate(binary.segments):
        flags = seg.raw_flags
        off, size = seg.file_offset, seg.physical_size
        doc = {
            "index": i,
            "type": ename(seg.type, "PT_"),
            "flags": rwx(flags),
            "readable": bool(flags & PF_R),
            "writable": bool(flags & PF_W),
            "executable": bool(flags & PF_X),
            "offset": hx(off),
            "virtual_address": hx(seg.virtual_address),
            "physical_address": hx(seg.physical_address),
            "file_size": size,
            "memory_size": seg.virtual_size,
            "alignment": hx(seg.alignment),
            "sections": guard(f"segment {i} sections", lambda s=seg: [x.name for x in s.sections], []),
            "entropy": entropy(data[off:off + size]) if size else None,
        }
        if off + size > len(data):
            doc["truncated"] = True
        docs.append(doc)
    return docs


def section_docs(binary):
    docs = []
    for i, sec in enumerate(binary.sections):
        flags = int(sec.flags)
        nobits = ename(sec.type, "SHT_") == "NOBITS"
        docs.append({
            "index": i,
            "name": sec.name,
            "type": ename(sec.type, "SHT_"),
            "flags": shf_letters(flags),
            "flags_list": [ename(f) for f in sec.flags_list],
            "address": hx(sec.virtual_address),
            "offset": hx(sec.file_offset),
            "size": sec.size,
            "entry_size": sec.entry_size,
            "alignment": sec.alignment,
            "link": sec.link,
            "info": sec.information,
            "entropy": None if nobits or sec.size == 0 else round(sec.entropy, 4),
        })
    return docs


def dynamic_docs(binary):
    docs = []
    for d in binary.dynamic_entries:
        tag = ename(d.tag, "DT_")
        detail = None
        if isinstance(d, (ELF.DynamicEntryLibrary, ELF.DynamicSharedObject,
                          ELF.DynamicEntryAuxiliary, ELF.DynamicEntryFilter)):
            detail = d.name
        elif isinstance(d, (ELF.DynamicEntryRpath, ELF.DynamicEntryRunPath)):
            detail = ":".join(d.paths)
        elif isinstance(d, ELF.DynamicEntryFlags):
            detail = " ".join(ename(f) for f in d.flags)
        elif isinstance(d, ELF.DynamicEntryArray):
            detail = " ".join(hx(a) for a in d.array)
        docs.append({"tag": tag, "value": hx(d.value), "detail": detail})
    return docs


def symbol_doc(sym, function_sections):
    shndx = sym.shndx
    if shndx == SHN_UNDEF:
        section = "UNDEF"
    elif shndx == SHN_ABS:
        section = "ABS"
    elif shndx == SHN_COMMON:
        section = "COMMON"
    else:
        section = sym.section.name if sym.section is not None else function_sections.get(shndx, str(shndx))
    version = None
    if sym.has_version:
        sv = sym.symbol_version
        if sv.has_auxiliary_version:
            version = sv.symbol_version_auxiliary.name
        elif sv.value & 0x7FFF == 0:
            version = "*local*"
        elif sv.value & 0x7FFF == 1:
            version = "*global*"
        else:
            version = str(sv.value & 0x7FFF)
        if sv.value & 0x8000:
            version += " (hidden)"
    doc = {
        "name": sym.name,
        "type": ename(sym.type),
        "binding": ename(sym.binding),
        "visibility": ename(sym.visibility),
        "section": section,
        "section_index": shndx,
        "value": hx(sym.value),
        "size": sym.size,
        "imported": bool(sym.imported),
        "exported": bool(sym.exported),
        "version": version,
    }
    demangled = sym.demangled_name
    if demangled and demangled != sym.name:
        doc["demangled"] = demangled
    return doc


def symbol_docs(symbols, label, section_names):
    out = []
    total = 0
    for sym in symbols:
        total += 1
        if total == 1 and sym.name == "" and sym.value == 0 and sym.shndx == 0:
            continue  # index 0, the mandatory null symbol
        if len(out) >= MAX_SYMBOLS:
            continue
        doc = guard(f"{label} symbol {total}", lambda s=sym: symbol_doc(s, section_names))
        if doc is not None:
            out.append(doc)
    if total - 1 > MAX_SYMBOLS:
        warn(f"{label} symbols truncated to {MAX_SYMBOLS} of {total}")
    return out


def stapsdt(desc, ptr_size, little):
    fmt = ("<" if little else ">") + ("QQQ" if ptr_size == 8 else "III")
    n = struct.calcsize(fmt)
    pc, base, sem = struct.unpack_from(fmt, desc)
    provider, name, args = (desc[n:].split(b"\x00") + [b"", b"", b""])[:3]
    return (f"{provider.decode(errors='replace')}:{name.decode(errors='replace')} pc={hx(pc)} "
            f"base={hx(base)} semaphore={hx(sem)} args={args.decode(errors='replace')}")


def note_docs(binary, ptr_size, little):
    docs = []
    for note in binary.notes:
        desc = bytes(note.description)
        ntype = ename(note.type)
        decoded = None
        if ntype == "GNU_BUILD_ID":
            decoded = desc.hex()
        elif isinstance(note, ELF.NoteAbi):
            decoded = f"{ename(note.abi)} {'.'.join(str(v) for v in note.version)}"
        elif isinstance(note, ELF.NoteGnuProperty):
            decoded = "; ".join(str(p) for p in note.properties)
        elif note.name == "stapsdt" and note.original_type == 3:
            decoded = guard("stapsdt note", lambda: stapsdt(desc, ptr_size, little))
        elif note.name == "FDO" and note.original_type == 0xCAFE1A7E:
            decoded = printable(desc)  # .note.package JSON (systemd package metadata)
        elif note.name == "Go" and note.original_type == 4:
            decoded = printable(desc)  # Go build ID
        else:
            text = printable(desc)
            if text is not None:
                decoded = text
            else:
                lines = str(note).splitlines()[1:]
                decoded = " ".join(line.strip() for line in lines) or None
        docs.append({
            "name": note.name.rstrip("\x00"),
            "type": ntype,
            "original_type": hx(note.original_type),
            "size": len(desc),
            "description_hex": desc[:MAX_NOTE_HEX].hex(),
            "decoded": decoded,
        })
    return docs


def relocation_docs(binary):
    counts = collections.Counter()
    for r in binary.relocations:
        counts[(ename(r.purpose), ename(r.type), ename(r.encoding))] += 1
    return [
        {"purpose": p, "type": t, "encoding": e, "count": c}
        for (p, t, e), c in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))
    ]


def read_pointer_array(sec, ptr_size, little):
    content = bytes(sec.content)
    fmt = ("<" if little else ">") + ("Q" if ptr_size == 8 else "I")
    return [struct.unpack_from(fmt, content, o)[0] for o in range(0, len(content) - ptr_size + 1, ptr_size)]


def init_fini(binary, ptr_size, little, addr_names):
    dyn = {ename(d.tag, "DT_"): d for d in binary.dynamic_entries}
    secs = {s.name: s for s in binary.sections}
    out = {}

    def named(addr):
        return {"address": hx(addr), "symbol": addr_names.get(addr)}

    for key, tag, sec_name in (("preinit_array", "PREINIT_ARRAY", ".preinit_array"),
                               ("init_array", "INIT_ARRAY", ".init_array"),
                               ("fini_array", "FINI_ARRAY", ".fini_array")):
        entries = None
        if tag in dyn and isinstance(dyn[tag], ELF.DynamicEntryArray):
            entries = list(dyn[tag].array)
        elif sec_name in secs:
            entries = guard(f"{sec_name} content", lambda s=secs[sec_name]: read_pointer_array(s, ptr_size, little))
        if entries:
            out[key] = [named(a) for a in entries]
    for key, tag in (("init", "INIT"), ("fini", "FINI")):
        if tag in dyn:
            out[key] = named(dyn[tag].value)
    return out


def upx_pack_header(data):
    """Decode the last plausible UPX PackHeader ("UPX!" + version/format/method/level)."""
    for m in reversed(list(re.finditer(rb"UPX!", data))):
        o = m.start()
        hdr = data[o:o + 32]
        if len(hdr) < 32:
            continue
        version, fmt, method, level = hdr[4], hdr[5], hdr[6], hdr[7]
        if not (10 <= version <= 20) or method not in UPX_METHODS:
            continue
        end = ">" if fmt >= 128 else "<"
        u_adler, c_adler, u_len, c_len, u_file_size = struct.unpack_from(end + "IIIII", hdr, 8)
        return {
            "offset": hx(o),
            "version": version,
            "format": UPX_FORMATS.get(fmt, str(fmt)),
            "method": UPX_METHODS[method],
            "level": level,
            "uncompressed_size": u_len,
            "compressed_size": c_len,
            "original_file_size": u_file_size,
            "filter": hx(hdr[28]),
        }
    return None


def packer_doc(binary, data):
    offsets = [m.start() for m in re.finditer(rb"UPX!", data)]
    info = re.search(rb"\$Info: This file is packed with the UPX[^$\x00]{0,120}\$", data)
    ident = re.search(rb"\$Id: UPX ([0-9][0-9A-Za-z.\-]{0,15})", data)
    sections = [s.name for s in binary.sections if s.name in UPX_SECTION_NAMES]
    doc = {
        "upx_marker": bool(offsets),
        "upx_marker_offsets": [hx(o) for o in offsets[:32]],
        "upx_sections": sections,
        "upx_info": info.group().decode("ascii", "replace") if info else None,
        "upx_version": ident.group(1).decode("ascii", "replace") if ident else None,
        "upx_pack_header": upx_pack_header(data) if offsets else None,
    }
    doc["packer"] = "UPX" if (offsets and (info or ident or doc["upx_pack_header"])) or sections else None
    return doc


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: elf-report <sample>")
    path = sys.argv[1]
    try:
        with open(path, "rb") as f:
            data = f.read()
    except OSError as e:
        sys.exit(f"elf-report: cannot read {path}: {e}")
    if data[:4] != b"\x7fELF":
        sys.exit(f"elf-report: {path} is not an ELF file (bad magic)")

    lief.logging.disable()
    binary = ELF.parse(path)
    if binary is None:
        sys.exit(f"elf-report: LIEF cannot parse {path}")

    h = binary.header
    header = guard("header", lambda: header_doc(h), {})
    is64 = ename(h.identity_class) == "ELF64"
    ptr_size = 8 if is64 else 4
    little = header.get("endianness") != "big"
    file_type = header.get("file_type")

    segments = guard("segments", lambda: segment_docs(binary, data), [])
    sections = guard("sections", lambda: section_docs(binary), [])
    section_names = {i: s["name"] for i, s in enumerate(sections)}
    dynamic = guard("dynamic", lambda: dynamic_docs(binary), [])

    dyn_symbols = guard("dynamic symbols", lambda: symbol_docs(binary.dynamic_symbols, "dynamic", section_names), [])
    static_symbols = guard("static symbols", lambda: symbol_docs(binary.symtab_symbols, "static", section_names), [])
    dyn_total = guard("dynamic symbol count", lambda: max(len(binary.dynamic_symbols) - 1, 0), 0)
    static_total = guard("static symbol count", lambda: max(len(binary.symtab_symbols) - 1, 0), 0)

    addr_names = {}
    for s in static_symbols + dyn_symbols:
        if s["type"] == "FUNC" and s["section"] not in ("UNDEF", "ABS") and s["value"] != "0x0":
            addr_names.setdefault(int(s["value"], 16), s["name"])

    interpreter = guard("interpreter", lambda: binary.interpreter if binary.has_interpreter else None)
    dyn_by_tag = collections.defaultdict(list)
    for d in dynamic:
        dyn_by_tag[d["tag"]].append(d)
    soname = next((d["detail"] for d in dyn_by_tag.get("SONAME", [])), None)
    libraries = [d["detail"] for d in dyn_by_tag.get("NEEDED", [])]
    rpath = [p for d in dyn_by_tag.get("RPATH", []) for p in (d["detail"] or "").split(":") if p]
    runpath = [p for d in dyn_by_tag.get("RUNPATH", []) for p in (d["detail"] or "").split(":") if p]

    version_requirements = guard("version requirements", lambda: [
        {"library": vr.name, "versions": [a.name for a in vr.get_auxiliary_symbols()]}
        for vr in binary.symbols_version_requirement
    ], [])
    version_definitions = guard("version definitions", lambda: [
        {"index": vd.ndx, "flags": vd.flags, "names": [a.name for a in vd.auxiliary_symbols]}
        for vd in binary.symbols_version_definition
    ], [])

    notes = guard("notes", lambda: note_docs(binary, ptr_size, little), [])
    relocations = guard("relocations", lambda: relocation_docs(binary), [])
    arrays = guard("init/fini", lambda: init_fini(binary, ptr_size, little, addr_names), {})

    # --- security features -------------------------------------------------
    seg_types = {s["type"] for s in segments}
    dyn_flags = sum(int(d["value"], 16) for d in dyn_by_tag.get("FLAGS", []))
    dyn_flags1 = sum(int(d["value"], 16) for d in dyn_by_tag.get("FLAGS_1", []))
    bind_now = bool(dyn_flags & DF_BIND_NOW or dyn_flags1 & DF_1_NOW or "BIND_NOW" in dyn_by_tag)
    has_dynamic = "DYNAMIC" in seg_types
    if "GNU_RELRO" not in seg_types:
        relro = "none"
    elif bind_now or not has_dynamic:
        relro = "full"
    else:
        relro = "partial"
    if not has_dynamic and interpreter is None:
        linking = "static"
    elif interpreter is None and file_type == "DYN" and dyn_flags1 & DF_1_PIE:
        linking = "static-pie"
    else:
        linking = "dynamic"
    pie = bool(guard("pie", lambda: binary.is_pie, False)) or linking == "static-pie"
    gnu_stack = [s for s in segments if s["type"] == "GNU_STACK"]
    if not gnu_stack:
        exec_stack = "missing"
    else:
        exec_stack = "yes" if gnu_stack[0]["executable"] else "no"
    all_names = {s["name"] for s in dyn_symbols} | {s["name"] for s in static_symbols}
    has_symbols = bool(all_names - {""})
    canary_syms = sorted(all_names & CANARY_SYMBOLS)
    fortified = sorted(n for n in all_names if FORTIFY_RE.match(n) and not n.startswith("__stack_chk"))
    stripped = ".symtab" not in {s["name"] for s in sections} and static_total == 0
    cet = {"IBT": None, "SHSTK": None}
    for n in notes:
        if n["type"] == "GNU_PROPERTY_TYPE_0" and n["decoded"]:
            for feat in cet:
                # X86Features with flag NONE = GNU_PROPERTY_X86_FEATURE_1_AND (the enabled set).
                if re.search(r"\(NONE, %s\)" % feat, n["decoded"]):
                    cet[feat] = True
    textrel = bool(dyn_flags & DF_TEXTREL or "TEXTREL" in dyn_by_tag)
    security = {
        "pie": pie,
        "nx": bool(guard("nx", lambda: binary.has_nx, False)),
        "relro": relro,
        "bind_now": bind_now,
        "stack_canary": True if canary_syms else (False if has_symbols else None),
        "canary_symbols": canary_syms,
        "fortify": True if fortified else (False if has_symbols else None),
        "fortified_functions": fortified,
        "stripped": stripped,
        "linking": linking,
        "executable_stack": exec_stack,
        "text_relocations": textrel,
        "rpath": rpath,
        "runpath": runpath,
        "cet_ibt": bool(cet["IBT"]),
        "cet_shstk": bool(cet["SHSTK"]),
    }

    packer = guard("packer", lambda: packer_doc(binary, data), {"packer": None})

    overlay = None
    if guard("overlay", lambda: binary.has_overlay, False):
        ov = bytes(binary.overlay)
        overlay = {"offset": hx(len(data) - len(ov)), "size": len(ov), "entropy": entropy(ov)}
    overlay_bytes = excerpt(data, len(data) - overlay["size"], 256) if overlay else None
    ep_bytes = guard("entry point bytes", lambda: entry_point_bytes(h.entrypoint, segments, data))

    # --- heuristic anomalies ----------------------------------------------
    anomalies = []

    def anomaly(severity, aid, description):
        anomalies.append({"severity": severity, "id": aid, "description": description})

    if packer.get("packer"):
        ph = packer.get("upx_pack_header") or {}
        details = [f"UPX {packer['upx_version']}"] if packer.get("upx_version") else []
        if ph:
            details += [ph["format"], ph["method"], f"original size {ph['original_file_size']}"]
        anomaly("high", "packed_upx", "Packed with UPX" + (f" ({', '.join(details)})" if details else ""))
    elif packer.get("upx_marker"):
        anomaly("medium", "upx_marker", "UPX! marker present without UPX banner (possibly modified UPX)")
    for s in segments:
        if s["type"] == "LOAD" and s["writable"] and s["executable"]:
            anomaly("high", "rwx_segment", f"Segment {s['index']} (LOAD) at {s['virtual_address']} is writable and executable ({s['flags']})")
        if s.get("truncated"):
            anomaly("medium", "segment_beyond_eof", f"Segment {s['index']} ({s['type']}) extends past the end of the file")
    entry = h.entrypoint
    loads = [s for s in segments if s["type"] == "LOAD"]
    if file_type in ("EXEC", "DYN") and not loads:
        anomaly("high", "no_load_segments", "No PT_LOAD segments: the file cannot be loaded")
    if entry or file_type == "EXEC":
        if entry == 0:
            anomaly("medium", "zero_entry_point", "Executable with entry point 0")
        elif loads:
            host = next((s for s in loads if int(s["virtual_address"], 16) <= entry < int(s["virtual_address"], 16) + s["memory_size"]), None)
            if host is None:
                anomaly("high", "entry_outside_segments", f"Entry point {hx(entry)} lies outside every loadable segment")
            elif not host["executable"]:
                anomaly("high", "entry_not_executable", f"Entry point {hx(entry)} lies in non-executable segment {host['index']} ({host['flags']})")
            if sections and host is not None:
                sec = next((s for s in sections if s["address"] != "0x0" and "A" in s["flags"] and int(s["address"], 16) <= entry < int(s["address"], 16) + s["size"]), None)
                if sec is None:
                    anomaly("medium", "entry_outside_sections", f"Entry point {hx(entry)} is not inside any section")
                elif sec["name"] not in (".text", ".init", "__libc_freeres_fn"):
                    anomaly("low", "entry_unusual_section", f"Entry point {hx(entry)} is in section {sec['name']!r}")
    if not sections:
        anomaly("medium", "no_section_headers", "No section header table (stripped with sstrip or packed)")
    elif h.section_header_offset + h.numberof_sections * h.section_header_size > len(data):
        anomaly("medium", "section_headers_beyond_eof", "Section header table extends past the end of the file")
    if stripped:
        anomaly("low", "stripped", "No static symbol table (.symtab): the binary is stripped")
    for s in sections:
        if "W" in s["flags"] and "X" in s["flags"]:
            anomaly("medium", "wx_section", f"Section {s['name']!r} is writable and executable")
        # Only code/data (PROGBITS): hash tables and compressed debug info are naturally dense.
        if (s["entropy"] or 0) >= HIGH_ENTROPY and s["size"] >= HIGH_ENTROPY_MIN_SIZE and s["type"] == "PROGBITS" \
                and "C" not in s["flags"] and s["name"] != ".gnu_debugdata" and not s["name"].startswith(".zdebug"):
            anomaly("medium", "high_entropy_section", f"Section {s['name']!r} has high entropy ({s['entropy']:.2f}), possibly packed or encrypted")
        if s["type"] != "NOBITS" and int(s["offset"], 16) + s["size"] > len(data):
            anomaly("medium", "section_beyond_eof", f"Section {s['name']!r} extends past the end of the file")
    if not sections:
        for s in loads:
            if (s["entropy"] or 0) >= HIGH_ENTROPY and s["file_size"] >= HIGH_ENTROPY_MIN_SIZE:
                anomaly("medium", "high_entropy_segment", f"Segment {s['index']} has high entropy ({s['entropy']:.2f}), possibly packed or encrypted")
    if overlay:
        anomaly("medium", "overlay", f"{overlay['size']} bytes of data beyond the last section/segment at {overlay['offset']} (entropy {overlay['entropy']:.2f})")
    if exec_stack == "yes":
        anomaly("medium", "executable_stack", "PT_GNU_STACK requests an executable stack")
    if interpreter is not None and not STD_INTERP_RE.match(interpreter):
        anomaly("medium", "unusual_interpreter", f"Non-standard program interpreter {interpreter!r}")
    for p in rpath + runpath:
        if not p.startswith("/") and not p.startswith("$ORIGIN") and not p.startswith("${ORIGIN}"):
            anomaly("low", "relative_rpath", f"Relative RPATH/RUNPATH entry {p!r} (library hijacking risk)")
    if textrel:
        anomaly("low", "text_relocations", "Text relocations (DT_TEXTREL): code pages are patched at load time")

    doc = {
        "tool": {"name": "elf-report", "lief_version": lief.__version__.split("-")[0]},
        "file": {
            "name": os.path.basename(path),
            "size": len(data),
            "md5": hashlib.md5(data).hexdigest(),
            "sha1": hashlib.sha1(data).hexdigest(),
            "sha256": hashlib.sha256(data).hexdigest(),
            "entropy": entropy(data),
        },
        "header": header,
        "interpreter": interpreter,
        "soname": soname,
        "libraries": libraries,
        "rpath": rpath,
        "runpath": runpath,
        "segments": segments,
        "sections": sections,
        "dynamic": dynamic,
        "version_requirements": version_requirements,
        "version_definitions": version_definitions,
        "dynamic_symbols_total": dyn_total,
        "dynamic_symbols": dyn_symbols,
        "static_symbols_total": static_total,
        "static_symbols": static_symbols,
        "notes": notes,
        "relocations_total": sum(r["count"] for r in relocations),
        "relocations": relocations,
        **arrays,
        "security": security,
        "packer": packer,
        "overlay": overlay,
        "entry_point_bytes": ep_bytes,
        "overlay_bytes": overlay_bytes,
        "anomalies": anomalies,
        "warnings": warnings,
    }
    json.dump(doc, sys.stdout, separators=(",", ":"))
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
