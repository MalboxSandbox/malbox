#!/usr/bin/env python3
"""pe-report: exhaustive static PE report for malbox-container-tools.

Usage: pe-report <sample>

Prints exactly one JSON document on stdout. Exits 0 whenever the file parsed
as a PE (problems in individual parts land in `errors`/`warnings`); exits 1
with a message on stderr when the file is not a PE at all.

Authenticode: certificates are parsed and the file's Authenticode digest is
compared with the signed one, but the signature and the certificate chain are
NOT verified (no trust store, no revocation, no signature maths).

Raw byte excerpts (base64, standard alphabet; offsets are "0x…" file offsets):
  entry_point_bytes: {rva, offset, size, bytes_b64} — first 128 file bytes at
      the entry point; null when the entry point is not backed by file data.
  overlay_bytes: {offset, size, bytes_b64} — first 256 contiguous bytes of the
      overlay excluding the Authenticode table (the bytes before the table when
      any, otherwise the bytes after it); null when there is no such overlay.
"""

import base64
import collections
import datetime
import hashlib
import math
import os
import sys
import time

import cryptography
import pefile
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.x509.oid import ExtendedKeyUsageOID

NOW = int(time.time())
ERRORS = []

# --------------------------------------------------------------------------
# helpers


def hx(value):
    return None if value is None else f"0x{value:x}"


def text(value):
    if value is None:
        return None
    if isinstance(value, (bytes, bytearray)):
        return value.decode("utf-8", "backslashreplace")
    return str(value)


def utc(ts):
    try:
        return datetime.datetime.fromtimestamp(ts, datetime.timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )
    except (OverflowError, OSError, ValueError):
        return None


def entropy(data):
    if not data:
        return 0.0
    n = len(data)
    return round(
        -sum(c / n * math.log2(c / n) for c in collections.Counter(data).values()), 4
    )


MAGICS = [
    (b"MZ", "MZ (PE/DOS executable)"),
    (b"PK\x03\x04", "PK (ZIP archive)"),
    (b"\x89PNG\r\n\x1a\n", "PNG image"),
    (b"GIF8", "GIF image"),
    (b"\xff\xd8\xff", "JPEG image"),
    (b"BM", "BMP image"),
    (b"\x00\x00\x01\x00", "ICO icon"),
    (b"\x00\x00\x02\x00", "CUR cursor"),
    (b"RIFF", "RIFF (AVI/WAV/ANI)"),
    (b"%PDF", "PDF document"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "OLE2 compound file"),
    (b"Rar!\x1a\x07", "RAR archive"),
    (b"7z\xbc\xaf\x27\x1c", "7-Zip archive"),
    (b"\x1f\x8b", "gzip"),
    (b"BZh", "bzip2"),
    (b"\xfd7zXZ\x00", "xz"),
    (b"MSCF", "CAB archive"),
    (b"\x7fELF", "ELF executable"),
    (b"{\\rtf", "RTF document"),
    (b"<?xml", "XML"),
    (b"\xef\xbb\xbf<?xml", "XML (UTF-8 BOM)"),
    (b"<assembly", "XML manifest"),
    (b"\xca\xfe\xba\xbe", "Mach-O fat / Java class"),
    (b"dex\n", "Android DEX"),
    (b"\x4c\x00\x00\x00\x01\x14\x02\x00", "Windows shortcut (LNK)"),
    (b"#!", "script (shebang)"),
    (b"ITSF", "CHM help file"),
    (b"\x00asm", "WebAssembly module"),
    (b"\x1aE\xdf\xa3", "Matroska/WebM"),
    (b"OggS", "Ogg media"),
    (b"ID3", "MP3 audio"),
    (b"\x28\x00\x00\x00", "DIB bitmap (BITMAPINFOHEADER)"),
    (b"\xfe\xff", "UTF-16BE text"),
    (b"\xff\xfe", "UTF-16LE text"),
]


def magic(data):
    for sig, name in MAGICS:
        if data.startswith(sig):
            return name
    return None


def blob(data, offset):
    """Description of a byte range of the file."""
    return {
        "offset": hx(offset),
        "size": len(data),
        "entropy": entropy(data),
        "md5": hashlib.md5(data).hexdigest(),
        "sha256": hashlib.sha256(data).hexdigest(),
        "magic": magic(data),
    }


def excerpt(data, offset, limit):
    """The first `limit` bytes of data[offset:] as a JSON byte excerpt."""
    chunk = data[offset:offset + limit]
    return {"offset": hx(offset), "size": len(chunk),
            "bytes_b64": base64.b64encode(chunk).decode("ascii")}


def struct_fields(struct, skip=()):
    """Every field of a pefile Structure, addresses as hex."""
    out = {}
    if struct is None:
        return out
    for keys in struct.__keys__:
        for key in keys:
            if key in skip or key in out:
                continue
            value = getattr(struct, key, None)
            if isinstance(value, int):
                out[key] = value
            elif isinstance(value, bytes):
                out[key] = text(value.rstrip(b"\x00"))
            elif value is not None:
                out[key] = str(value)
    return out


def flags(value, table):
    return [name for name, bit in table if bit and value & bit == bit]


def part(name, fn, *args):
    """Run one report part; record its failure instead of aborting."""
    try:
        return fn(*args)
    except Exception as exc:  # noqa: BLE001 - malformed samples raise anything
        ERRORS.append(f"{name}: {type(exc).__name__}: {exc}")
        return None


def flag_table(table, prefix, skip=None):
    """(short name, bit) pairs of a pefile flag table."""
    return [
        (n[len(prefix):], v)
        for n, v in pefile.retrieve_flags(table, prefix)
        if not (skip and n.startswith(skip))
    ]


IMAGE_FLAGS = flag_table(pefile.IMAGE_CHARACTERISTICS, "IMAGE_FILE_")
DLL_FLAGS = flag_table(pefile.DLL_CHARACTERISTICS, "IMAGE_DLLCHARACTERISTICS_")
SCN_FLAGS = flag_table(pefile.SECTION_CHARACTERISTICS, "IMAGE_SCN_", skip="IMAGE_SCN_ALIGN_")
SCN_EXEC, SCN_READ, SCN_WRITE, SCN_CODE = 0x20000000, 0x40000000, 0x80000000, 0x20
DIR_NAMES = [
    "EXPORT", "IMPORT", "RESOURCE", "EXCEPTION", "SECURITY", "BASERELOC", "DEBUG",
    "ARCHITECTURE", "GLOBALPTR", "TLS", "LOAD_CONFIG", "BOUND_IMPORT", "IAT",
    "DELAY_IMPORT", "COM_DESCRIPTOR", "RESERVED",
]
STANDARD_SECTIONS = {
    ".text", ".data", ".rdata", ".idata", ".edata", ".pdata", ".rsrc", ".reloc",
    ".tls", ".bss", ".crt", ".CRT", ".debug", ".didat", ".gfids", ".giats",
    ".00cfg", ".xdata", ".sxdata", ".textbss", ".code", "CODE", "DATA", "BSS",
    ".INIT", "INIT", "PAGE", ".orpc", ".ndata", ".retplne", ".voltbl", ".fptable",
    ".mrdata", ".msvcjmc", ".rodata", ".buildid", ".eh_fram", ".tlS", ".cormeta",
    ".sdata", ".srdata", "_RDATA", ".wpp_sf", ".guids", ".nep", ".imrsiv",
    ".gehcont", ".rtc", ".detourc", ".detourd", ".00dbg", ".gxfg", ".gljmp", ".a64xrm",
    ".hexpthk", "fothk", "GFIDS", "PAGELK", "POOLMI", "POOLCODE", "INITKDBG", "PAGEVRFY",
    "PAGEKD", "PAGEHDLS", "PAGEBGFX", "PAGEWx86", "RT", ".fptable", "minATL", ".winapi",
}
# Section names well-known packers/protectors leave behind.
PACKER_SECTIONS = {
    "UPX0": "UPX", "UPX1": "UPX", "UPX2": "UPX", "UPX!": "UPX", ".UPX0": "UPX",
    ".UPX1": "UPX", ".aspack": "ASPack", ".adata": "ASPack", "ASPack": "ASPack",
    ".ASPack": "ASPack", ".themida": "Themida", ".winlice": "WinLicense",
    ".vmp0": "VMProtect", ".vmp1": "VMProtect", ".vmp2": "VMProtect",
    ".enigma1": "Enigma", ".enigma2": "Enigma", ".MPRESS1": "MPRESS",
    ".MPRESS2": "MPRESS", "MPRESS1": "MPRESS", "MPRESS2": "MPRESS",
    ".petite": "Petite", "petite": "Petite", ".packed": "generic packer",
    "pebundle": "PEBundle", "PEBundle": "PEBundle", "PEC2": "PECompact",
    "PEC2TO": "PECompact", "PEC2MO": "PECompact", "PECompact2": "PECompact",
    ".nsp0": "NsPack", ".nsp1": "NsPack", ".nsp2": "NsPack", "nsp0": "NsPack",
    "nsp1": "NsPack", "nsp2": "NsPack", ".perplex": "Perplex", ".spack": "Simple Pack",
    ".yP": "Y0da Protector", ".y0da": "Y0da Protector", ".svkp": "SVKP",
    ".taz": "PESpin", ".pec": "PECompact", ".pec1": "PECompact", ".pec2": "PECompact",
    "ProCrypt": "ProCrypt", ".ccg": "CCG", ".charmve": "PIN tool", ".boom": "Boomerang",
    "kkrunchy": "kkrunchy", ".mackt": "ImpRec", ".MaskPE": "MaskPE", "MEW": "MEW",
    ".neolit": "NeoLite", ".neolite": "NeoLite", "PELOCKnt": "PELock",
    ".RLPack": "RLPack", ".rmnet": "Ramnit", ".sforce3": "StarForce",
    ".seau": "SeauSFX", ".shrink1": "Shrinker", ".shrink2": "Shrinker",
    ".shrink3": "Shrinker", ".stab": "PESpin", ".pelock": "PELock",
    ".ByDwing": "Dwing", ".gentee": "Gentee", ".WWPACK": "WWPack", ".WWP32": "WWPack",
    "lz32.dll": "Crinkler", ".epack": "ePack", "FSG!": "FSG", ".lif": "Packman",
    ".Upack": "Upack", ".ByOsiris": "Upack", ".imports": "generic packer",
    ".pinclie": "PIN tool", ".dyamarC": "DYAMAR", ".dyamarD": "DYAMAR",
    ".ecode": "Enigma", ".edata0": "generic packer", ".tsuarch": "TSULoader",
    ".tsustub": "TSULoader", ".xpack": "XPack", ".XPack": "XPack",
}
SUSPICIOUS_APIS = {
    "process injection": [
        "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "CreateRemoteThreadEx",
        "NtCreateThreadEx", "RtlCreateUserThread", "QueueUserAPC", "NtQueueApcThread",
        "SetThreadContext", "NtSetContextThread", "NtUnmapViewOfSection",
        "ZwUnmapViewOfSection", "NtMapViewOfSection", "NtWriteVirtualMemory",
    ],
    "anti-debugging": [
        "IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess",
        "OutputDebugStringA", "OutputDebugStringW", "NtSetInformationThread",
        "ZwQueryInformationProcess",
    ],
    "keylogging / input capture": [
        "SetWindowsHookExA", "SetWindowsHookExW", "GetAsyncKeyState", "GetKeyState",
        "GetKeyboardState", "RegisterRawInputDevices", "GetRawInputData",
    ],
    "dynamic API resolution": [
        "LoadLibraryA", "LoadLibraryW", "LoadLibraryExA", "LoadLibraryExW",
        "GetProcAddress", "LdrLoadDll", "LdrGetProcedureAddress",
    ],
    "memory protection": ["VirtualProtect", "VirtualProtectEx", "NtProtectVirtualMemory"],
    "privilege manipulation": [
        "AdjustTokenPrivileges", "OpenProcessToken", "LookupPrivilegeValueA",
        "LookupPrivilegeValueW", "ImpersonateLoggedOnUser", "DuplicateTokenEx",
    ],
    "service manipulation": [
        "CreateServiceA", "CreateServiceW", "StartServiceA", "StartServiceW",
        "OpenSCManagerA", "OpenSCManagerW", "ChangeServiceConfigA", "ChangeServiceConfigW",
    ],
    "process enumeration": [
        "CreateToolhelp32Snapshot", "Process32First", "Process32FirstW", "Process32Next",
        "Process32NextW", "EnumProcesses",
    ],
    "networking": [
        "InternetOpenA", "InternetOpenW", "InternetOpenUrlA", "InternetOpenUrlW",
        "InternetConnectA", "InternetConnectW", "HttpSendRequestA", "HttpSendRequestW",
        "URLDownloadToFileA", "URLDownloadToFileW", "WinHttpOpen", "WinHttpConnect",
        "WSAStartup", "connect", "socket",
    ],
    "process creation": [
        "CreateProcessA", "CreateProcessW", "WinExec", "ShellExecuteA", "ShellExecuteW",
        "ShellExecuteExA", "ShellExecuteExW", "CreateProcessAsUserA", "CreateProcessAsUserW",
    ],
    "cryptography": [
        "CryptEncrypt", "CryptDecrypt", "CryptGenKey", "CryptAcquireContextA",
        "CryptAcquireContextW", "BCryptEncrypt", "BCryptDecrypt",
    ],
}
API_GROUP = {api: group for group, apis in SUSPICIOUS_APIS.items() for api in apis}

# --------------------------------------------------------------------------
# parts


def section_of(pe, rva):
    for s in pe.sections:
        size = max(s.Misc_VirtualSize, s.SizeOfRawData)
        if s.VirtualAddress <= rva < s.VirtualAddress + size:
            return s
    return None


def section_name(s):
    return None if s is None else text(s.Name.rstrip(b"\x00"))


def pe_checksum(pe, data):
    """pefile's generate_checksum without its per-dword Python loop.

    Summing every dword first and folding the carries afterwards gives the
    same end-around-carry sum as adding them one by one.
    """
    skip = (pe.OPTIONAL_HEADER.get_file_offset() + 64) // 4
    aligned = len(data) // 4 * 4
    words = memoryview(data)[:aligned].cast("I")
    total = sum(words)
    if skip < len(words):
        total -= words[skip]
    if aligned < len(data):
        total += int.from_bytes(data[aligned:].ljust(4, b"\x00"), "little")
    while total >> 32:
        total = (total & 0xFFFFFFFF) + (total >> 32)
    total = (total & 0xFFFF) + (total >> 16)
    total = (total + (total >> 16)) & 0xFFFF
    return total + len(data)


def headers(pe, data):
    fh, oh = pe.FILE_HEADER, pe.OPTIONAL_HEADER
    machine = pefile.MACHINE_TYPE.get(fh.Machine)
    subsystem = pefile.SUBSYSTEM_TYPE.get(oh.Subsystem)
    ep = oh.AddressOfEntryPoint
    computed = part("checksum", pe_checksum, pe, data)
    out = {
        "dos": struct_fields(pe.DOS_HEADER, skip=("e_res", "e_res2")),
        "nt_signature": hx(pe.NT_HEADERS.Signature),
        "file": {
            "machine": hx(fh.Machine),
            "machine_name": machine and machine.replace("IMAGE_FILE_MACHINE_", ""),
            "number_of_sections": fh.NumberOfSections,
            "timestamp": fh.TimeDateStamp,
            "timestamp_utc": utc(fh.TimeDateStamp),
            "pointer_to_symbol_table": hx(fh.PointerToSymbolTable),
            "number_of_symbols": fh.NumberOfSymbols,
            "size_of_optional_header": fh.SizeOfOptionalHeader,
            "characteristics": hx(fh.Characteristics),
            "characteristics_flags": flags(fh.Characteristics, IMAGE_FLAGS),
        },
        "optional": {
            "magic": hx(oh.Magic),
            "linker_version": f"{oh.MajorLinkerVersion}.{oh.MinorLinkerVersion}",
            "size_of_code": oh.SizeOfCode,
            "size_of_initialized_data": oh.SizeOfInitializedData,
            "size_of_uninitialized_data": oh.SizeOfUninitializedData,
            "entry_point": hx(ep),
            "entry_point_section": section_name(section_of(pe, ep)),
            "base_of_code": hx(oh.BaseOfCode),
            "base_of_data": hx(getattr(oh, "BaseOfData", None)),
            "image_base": hx(oh.ImageBase),
            "section_alignment": oh.SectionAlignment,
            "file_alignment": oh.FileAlignment,
            "os_version": f"{oh.MajorOperatingSystemVersion}.{oh.MinorOperatingSystemVersion}",
            "image_version": f"{oh.MajorImageVersion}.{oh.MinorImageVersion}",
            "subsystem_version": f"{oh.MajorSubsystemVersion}.{oh.MinorSubsystemVersion}",
            "win32_version_value": oh.Reserved1,
            "size_of_image": oh.SizeOfImage,
            "size_of_headers": oh.SizeOfHeaders,
            "checksum": hx(oh.CheckSum),
            "checksum_computed": hx(computed),
            "checksum_valid": None if computed is None else oh.CheckSum == computed,
            "subsystem": oh.Subsystem,
            "subsystem_name": subsystem and subsystem.replace("IMAGE_SUBSYSTEM_", ""),
            "dll_characteristics": hx(oh.DllCharacteristics),
            "dll_characteristics_flags": flags(oh.DllCharacteristics, DLL_FLAGS),
            "size_of_stack_reserve": oh.SizeOfStackReserve,
            "size_of_stack_commit": oh.SizeOfStackCommit,
            "size_of_heap_reserve": oh.SizeOfHeapReserve,
            "size_of_heap_commit": oh.SizeOfHeapCommit,
            "loader_flags": hx(oh.LoaderFlags),
            "number_of_rva_and_sizes": oh.NumberOfRvaAndSizes,
        },
    }
    return out


def data_directories(pe):
    out = []
    for i, d in enumerate(pe.OPTIONAL_HEADER.DATA_DIRECTORY):
        name = DIR_NAMES[i] if i < len(DIR_NAMES) else str(i)
        # The security directory holds a file offset, not an RVA.
        in_section = None if name == "SECURITY" else section_name(section_of(pe, d.VirtualAddress))
        out.append({
            "index": i,
            "name": name,
            "rva": hx(d.VirtualAddress),
            "size": d.Size,
            "present": bool(d.VirtualAddress or d.Size),
            "section": in_section if d.VirtualAddress else None,
        })
    return out


def sections(pe, file_size):
    out = []
    for i, s in enumerate(pe.sections):
        c = s.Characteristics
        perms = (
            ("r" if c & SCN_READ else "-")
            + ("w" if c & SCN_WRITE else "-")
            + ("x" if c & SCN_EXEC else "-")
        )
        data = s.get_data()
        out.append({
            "index": i,
            "name": section_name(s),
            "name_raw": s.Name.hex(),
            "virtual_address": hx(s.VirtualAddress),
            "virtual_size": s.Misc_VirtualSize,
            "raw_offset": hx(s.PointerToRawData),
            "raw_size": s.SizeOfRawData,
            "raw_end_beyond_file": s.PointerToRawData + s.SizeOfRawData > file_size,
            "pointer_to_relocations": hx(s.PointerToRelocations),
            "number_of_relocations": s.NumberOfRelocations,
            "pointer_to_linenumbers": hx(s.PointerToLinenumbers),
            "number_of_linenumbers": s.NumberOfLinenumbers,
            "characteristics": hx(c),
            "characteristics_flags": flags(c, SCN_FLAGS),
            "permissions": perms,
            "entropy": entropy(data),
            "md5": hashlib.md5(data).hexdigest(),
            "sha256": hashlib.sha256(data).hexdigest(),
        })
    return out


def import_list(entries, delay):
    out = []
    for e in entries:
        functions = []
        for imp in e.imports:
            functions.append({
                "name": text(imp.name),
                "ordinal": imp.ordinal if imp.import_by_ordinal or imp.name is None else None,
                "hint": imp.hint,
                "iat_address": hx(imp.address),
                "bound": hx(imp.bound) if imp.bound else None,
            })
        out.append({
            "dll": text(e.dll),
            "delay_load": delay,
            "timestamp": getattr(e.struct, "TimeDateStamp", None)
            or getattr(e.struct, "dwTimeStamp", None),
            "functions": functions,
        })
    return out


def imports(pe):
    out = []
    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        out += import_list(pe.DIRECTORY_ENTRY_IMPORT, False)
    if hasattr(pe, "DIRECTORY_ENTRY_DELAY_IMPORT"):
        out += import_list(pe.DIRECTORY_ENTRY_DELAY_IMPORT, True)
    return out


def bound_imports(pe):
    out = []
    for b in getattr(pe, "DIRECTORY_ENTRY_BOUND_IMPORT", []):
        out.append({
            "dll": text(b.name),
            "timestamp": b.struct.TimeDateStamp,
            "timestamp_utc": utc(b.struct.TimeDateStamp),
            "forwarder_refs": [text(r.name) for r in b.entries],
        })
    return out


def exports(pe):
    if not hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
        return None
    d = pe.DIRECTORY_ENTRY_EXPORT
    st = d.struct
    return {
        "dll_name": text(d.name),
        "timestamp": st.TimeDateStamp,
        "timestamp_utc": utc(st.TimeDateStamp),
        "version": f"{st.MajorVersion}.{st.MinorVersion}",
        "ordinal_base": st.Base,
        "number_of_functions": st.NumberOfFunctions,
        "number_of_names": st.NumberOfNames,
        "functions": [
            {
                "ordinal": sym.ordinal,
                "name": text(sym.name),
                "rva": hx(sym.address),
                "section": section_name(section_of(pe, sym.address)) if sym.address else None,
                "forwarder": text(sym.forwarder),
            }
            for sym in d.symbols
        ],
    }


def lang_name(lang, sublang):
    name = pefile.LANG.get(lang)
    sub = pefile.get_sublang_name_for_lang(lang, sublang) if name else None
    return (
        name and name.replace("LANG_", ""),
        sub and sub.replace("SUBLANG_", ""),
    )


def res_label(entry):
    return text(entry.name.string) if entry.name is not None else entry.id


def resources(pe):
    out = []
    if not hasattr(pe, "DIRECTORY_ENTRY_RESOURCE"):
        return out
    for t in pe.DIRECTORY_ENTRY_RESOURCE.entries:
        if t.name is not None:
            type_name = text(t.name.string)
        else:
            type_name = pefile.RESOURCE_TYPE.get(t.id, str(t.id))
            if isinstance(type_name, str):
                type_name = type_name.replace("RT_", "")
        for n in getattr(getattr(t, "directory", None), "entries", []):
            for leaf in getattr(getattr(n, "directory", None), "entries", []):
                if not hasattr(leaf, "data"):
                    continue
                rva, size = leaf.data.struct.OffsetToData, leaf.data.struct.Size
                lang, sub = lang_name(leaf.data.lang, leaf.data.sublang)
                row = {
                    "type": type_name,
                    "type_id": t.id,
                    "name": res_label(n),
                    "language_id": leaf.id,
                    "language": lang,
                    "sublanguage": sub,
                    "codepage": leaf.data.struct.CodePage,
                    "rva": hx(rva),
                    "offset": None,
                    "size": size,
                }
                try:
                    data = pe.get_data(rva, size)
                    row.update(blob(data, pe.get_offset_from_rva(rva)))
                    row["size"] = size
                    row["truncated"] = len(data) < size
                except Exception as exc:  # noqa: BLE001
                    row["error"] = f"{type(exc).__name__}: {exc}"
                out.append(row)
    return out


def version_info(pe):
    if not hasattr(pe, "FileInfo") and not hasattr(pe, "VS_FIXEDFILEINFO"):
        return None
    strings, translations = [], []
    for group in getattr(pe, "FileInfo", []):
        for fi in group:
            key = getattr(fi, "Key", b"")
            if key == b"StringFileInfo":
                for table in fi.StringTable:
                    strings.append({
                        "lang_codepage": text(table.LangID),
                        "entries": {text(k): text(v) for k, v in table.entries.items()},
                    })
            elif key == b"VarFileInfo":
                for var in fi.Var:
                    for k, v in var.entry.items():
                        if text(k) == "Translation":
                            translations += str(text(v)).split(", ")
    fixed = None
    vs = getattr(pe, "VS_FIXEDFILEINFO", None)
    if vs:
        f = vs[0]
        fixed = {
            "signature": hx(f.Signature),
            "struct_version": hx(f.StrucVersion),
            "file_version": "%d.%d.%d.%d" % (
                f.FileVersionMS >> 16, f.FileVersionMS & 0xFFFF,
                f.FileVersionLS >> 16, f.FileVersionLS & 0xFFFF),
            "product_version": "%d.%d.%d.%d" % (
                f.ProductVersionMS >> 16, f.ProductVersionMS & 0xFFFF,
                f.ProductVersionLS >> 16, f.ProductVersionLS & 0xFFFF),
            "file_flags_mask": hx(f.FileFlagsMask),
            "file_flags": hx(f.FileFlags),
            "file_os": hx(f.FileOS),
            "file_type": hx(f.FileType),
            "file_subtype": hx(f.FileSubtype),
            "file_date": hx((f.FileDateMS << 32) | f.FileDateLS),
        }
    return {"strings": strings, "translations": translations, "fixed": fixed}


def guid(cv):
    return "%08x-%04x-%04x-%02x%02x-%s" % (
        cv.Signature_Data1, cv.Signature_Data2, cv.Signature_Data3,
        cv.Signature_Data4, cv.Signature_Data5, bytes(cv.Signature_Data6).hex(),
    )


def debug(pe):
    out = []
    for d in getattr(pe, "DIRECTORY_ENTRY_DEBUG", []):
        st = d.struct
        tname = pefile.DEBUG_TYPE.get(st.Type)
        row = {
            "type": st.Type,
            "type_name": tname.replace("IMAGE_DEBUG_TYPE_", "") if isinstance(tname, str) else None,
            "timestamp": st.TimeDateStamp,
            "timestamp_utc": utc(st.TimeDateStamp),
            "version": f"{st.MajorVersion}.{st.MinorVersion}",
            "size": st.SizeOfData,
            "rva": hx(st.AddressOfRawData),
            "offset": hx(st.PointerToRawData),
        }
        e = getattr(d, "entry", None)
        if e is not None:
            sig = bytes(getattr(e, "CvSignature", b""))
            if sig == b"RSDS":
                row.update({
                    "codeview": "RSDS (PDB 7.0)",
                    "pdb_path": text(e.PdbFileName.rstrip(b"\x00")),
                    "guid": guid(e),
                    "age": e.Age,
                })
            elif sig == b"NB10":
                row.update({
                    "codeview": "NB10 (PDB 2.0)",
                    "pdb_path": text(e.PdbFileName.rstrip(b"\x00")),
                    "pdb_signature": hx(e.Signature),
                    "age": e.Age,
                })
            elif hasattr(e, "__keys__"):
                row["entry"] = struct_fields(e)
        out.append(row)
    return out


def tls(pe):
    if not hasattr(pe, "DIRECTORY_ENTRY_TLS"):
        return None
    st = pe.DIRECTORY_ENTRY_TLS.struct
    base = pe.OPTIONAL_HEADER.ImageBase
    callbacks = []
    va = st.AddressOfCallBacks
    if va:
        ptr = va - base
        step = 8 if pe.PE_TYPE == pefile.OPTIONAL_HEADER_MAGIC_PE_PLUS else 4
        read = pe.get_qword_at_rva if step == 8 else pe.get_dword_at_rva
        for _ in range(256):
            cb = read(ptr)
            if not cb:
                break
            rva = cb - base
            callbacks.append({
                "va": hx(cb),
                "rva": hx(rva),
                "section": section_name(section_of(pe, rva)),
            })
            ptr += step
    return {
        "start_address_of_raw_data": hx(st.StartAddressOfRawData),
        "end_address_of_raw_data": hx(st.EndAddressOfRawData),
        "address_of_index": hx(st.AddressOfIndex),
        "address_of_callbacks": hx(va),
        "size_of_zero_fill": st.SizeOfZeroFill,
        "characteristics": hx(st.Characteristics),
        "callbacks": callbacks,
    }


def rol32(value, count):
    count &= 31
    value &= 0xFFFFFFFF
    return ((value << count) | (value >> (32 - count))) & 0xFFFFFFFF


def rich_header(pe, data):
    rich = pe.parse_rich_header()
    if not rich:
        return None
    values = rich["values"]
    entries = []
    for i in range(0, len(values) - 1, 2):
        compid, count = values[i], values[i + 1]
        entries.append({
            "comp_id": hx(compid),
            "product_id": compid >> 16,
            "build": compid & 0xFFFF,
            "count": count,
        })
    # The checksum seeds with the DOS header/stub bytes before "DanS"
    # (e_lfanew skipped), then adds every comp id rotated by its count.
    start = data.find(bytes(x ^ y for x, y in zip(b"DanS", rich["key"])))
    checksum_valid = None
    if 0 < start < 0x1000:
        csum = start
        for i in range(start):
            if 0x3C <= i < 0x40:
                continue
            csum = (csum + rol32(data[i], i)) & 0xFFFFFFFF
        for e in entries:
            csum = (csum + rol32(int(e["comp_id"], 16), e["count"])) & 0xFFFFFFFF
        checksum_valid = csum == int.from_bytes(rich["key"], "little")
    return {
        "offset": hx(start) if start >= 0 else None,
        "key": rich["key"].hex(),
        "checksum": hx(int.from_bytes(rich["key"], "little")),
        "checksum_valid": checksum_valid,
        "hash_md5": part("rich hash", pe.get_rich_header_hash),
        "entries": entries,
    }


def load_config(pe):
    if not hasattr(pe, "DIRECTORY_ENTRY_LOAD_CONFIG"):
        return None
    st = pe.DIRECTORY_ENTRY_LOAD_CONFIG.struct
    fields = struct_fields(st)
    out = {k: (hx(v) if isinstance(v, int) and k not in ("Size", "SEHandlerCount",
           "GuardCFFunctionCount", "GuardAddressTakenIatEntryCount",
           "GuardLongJumpTargetCount", "GuardEHContinuationCount",
           "MajorVersion", "MinorVersion", "TimeDateStamp") else v)
           for k, v in fields.items()}
    guard = fields.get("GuardFlags")
    if guard is not None:
        out["GuardFlagsNames"] = [
            n for n, bit in [
                ("CF_INSTRUMENTED", 0x100), ("CFW_INSTRUMENTED", 0x200),
                ("CF_FUNCTION_TABLE_PRESENT", 0x400), ("SECURITY_COOKIE_UNUSED", 0x800),
                ("PROTECT_DELAYLOAD_IAT", 0x1000), ("DELAYLOAD_IAT_IN_ITS_OWN_SECTION", 0x2000),
                ("CF_EXPORT_SUPPRESSION_INFO_PRESENT", 0x4000), ("CF_ENABLE_EXPORT_SUPPRESSION", 0x8000),
                ("CF_LONGJUMP_TABLE_PRESENT", 0x10000), ("RF_INSTRUMENTED", 0x20000),
                ("RF_ENABLE", 0x40000), ("RF_STRICT", 0x80000), ("RETPOLINE_PRESENT", 0x100000),
                ("EH_CONTINUATION_TABLE_PRESENT", 0x400000), ("XFG_ENABLED", 0x800000),
                ("CASTGUARD_PRESENT", 0x1000000), ("MEMCPY_PRESENT", 0x2000000),
            ] if guard & bit
        ]
    return out


def dotnet(pe):
    d = pe.OPTIONAL_HEADER.DATA_DIRECTORY[14]
    if not d.VirtualAddress:
        return None
    raw = pe.get_data(d.VirtualAddress, 72)
    u16 = lambda b, o: int.from_bytes(b[o:o + 2], "little")  # noqa: E731
    u32 = lambda b, o: int.from_bytes(b[o:o + 4], "little")  # noqa: E731
    clr_flags = u32(raw, 16)
    out = {
        "header_size": u32(raw, 0),
        "runtime_version": f"{u16(raw, 4)}.{u16(raw, 6)}",
        "metadata_rva": hx(u32(raw, 8)),
        "metadata_size": u32(raw, 12),
        "flags": hx(clr_flags),
        "flags_names": [n for n, bit in [
            ("ILONLY", 0x1), ("32BITREQUIRED", 0x2), ("IL_LIBRARY", 0x4),
            ("STRONGNAMESIGNED", 0x8), ("NATIVE_ENTRYPOINT", 0x10),
            ("TRACKDEBUGDATA", 0x10000), ("32BITPREFERRED", 0x20000),
        ] if clr_flags & bit],
        "entry_point": hx(u32(raw, 20)),
        "resources_rva": hx(u32(raw, 24)),
        "resources_size": u32(raw, 28),
        "strong_name_signature_rva": hx(u32(raw, 32)),
        "strong_name_signature_size": u32(raw, 36),
        "vtable_fixups_size": u32(raw, 52),
        "managed_native_header_size": u32(raw, 68),
        "metadata_version": None,
        "streams": [],
    }
    md_rva, md_size = u32(raw, 8), u32(raw, 12)
    md = pe.get_data(md_rva, min(md_size, 4096)) if md_rva else b""
    if md[:4] == b"BSJB":
        vlen = u32(md, 12)
        out["metadata_version"] = text(md[16:16 + vlen].split(b"\x00")[0])
        pos = 16 + vlen + 2
        count = u16(md, pos)
        pos += 2
        for _ in range(min(count, 16)):
            offset, size = u32(md, pos), u32(md, pos + 4)
            end = md.index(b"\x00", pos + 8)
            out["streams"].append({
                "name": text(md[pos + 8:end]),
                "offset": hx(offset),
                "size": size,
            })
            pos = (end + 4) & ~3
    return out


# --------------------------------------------------------------------------
# Authenticode (minimal DER walker; nothing here verifies signatures)

OID_NAMES = {
    "1.3.14.3.2.26": "sha1", "2.16.840.1.101.3.4.2.1": "sha256",
    "2.16.840.1.101.3.4.2.2": "sha384", "2.16.840.1.101.3.4.2.3": "sha512",
    "1.2.840.113549.2.5": "md5",
}
OID_SIGNING_TIME = "1.2.840.113549.1.9.5"
OID_COUNTERSIG = "1.2.840.113549.1.9.6"
OID_SPC_OPUS = "1.3.6.1.4.1.311.2.1.12"
OID_RFC3161 = "1.3.6.1.4.1.311.3.3.1"
OID_NESTED = "1.3.6.1.4.1.311.2.4.1"


def der(buf, pos):
    """(tag, header start, content start, content end) of the TLV at pos."""
    tag = buf[pos]
    length = buf[pos + 1]
    cstart = pos + 2
    if length & 0x80:
        n = length & 0x7F
        if n == 0 or n > 4:
            raise ValueError("unsupported DER length")
        length = int.from_bytes(buf[cstart:cstart + n], "big")
        cstart += n
    if cstart + length > len(buf):
        raise ValueError("DER element runs past its container")
    return tag, pos, cstart, cstart + length


def children(buf, tlv):
    _, _, pos, end = tlv
    out = []
    while pos < end:
        child = der(buf, pos)
        out.append(child)
        pos = child[3]
    return out


def oid(buf, tlv):
    raw = buf[tlv[2]:tlv[3]]
    arcs = [raw[0] // 40, raw[0] % 40]
    value = 0
    for b in raw[1:]:
        value = (value << 7) | (b & 0x7F)
        if not b & 0x80:
            arcs.append(value)
            value = 0
    return ".".join(map(str, arcs))


def der_time(buf, tlv):
    raw = buf[tlv[2]:tlv[3]].decode("ascii")
    if tlv[0] == 0x17:  # UTCTime YYMMDDhhmmssZ
        year = int(raw[:2])
        raw = ("19" if year >= 50 else "20") + raw
    return f"{raw[0:4]}-{raw[4:6]}-{raw[6:8]}T{raw[8:10]}:{raw[10:12]}:{raw[12:14]}Z"


def attributes(buf, tlv):
    out = {}
    for attr in children(buf, tlv):
        parts = children(buf, attr)
        out.setdefault(oid(buf, parts[0]), []).extend(children(buf, parts[1]))
    return out


def describe_cert(cert, role):
    def name(n):
        try:
            return n.rfc4514_string()
        except Exception:  # noqa: BLE001
            return str(n)
    out = {
        "role": role,
        "subject": name(cert.subject),
        "issuer": name(cert.issuer),
        "serial": hx(cert.serial_number),
        "version": cert.version.name,
        "not_before": cert.not_valid_before_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "not_after": cert.not_valid_after_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "expired_now": cert.not_valid_after_utc.timestamp() < NOW,
        "self_issued": cert.subject == cert.issuer,
        "sha1": cert.fingerprint(hashes.SHA1()).hex(),
        "sha256": cert.fingerprint(hashes.SHA256()).hex(),
        "signature_algorithm": getattr(cert.signature_hash_algorithm, "name", None),
        "public_key": type(cert.public_key()).__name__.lstrip("_").replace("PublicKey", ""),
        "public_key_bits": getattr(cert.public_key(), "key_size", None),
        "is_ca": None,
        "extended_key_usage": [],
    }
    try:
        out["is_ca"] = cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    except x509.ExtensionNotFound:
        pass
    try:
        eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        known = {ExtendedKeyUsageOID.CODE_SIGNING: "code_signing",
                 ExtendedKeyUsageOID.TIME_STAMPING: "time_stamping"}
        out["extended_key_usage"] = [known.get(u, u.dotted_string) for u in eku]
    except x509.ExtensionNotFound:
        pass
    return out


def issuer_serial(buf, ias_tlv):
    """(issuer Name DER, serial) of an IssuerAndSerialNumber, or None."""
    ias = children(buf, ias_tlv)
    if len(ias) < 2 or ias[0][0] != 0x30:
        return None
    return buf[ias[0][1]:ias[0][3]], int.from_bytes(buf[ias[1][2]:ias[1][3]], "big", signed=True)


def signed_data(buf, ci_tlv, role, ctx):
    """Parse a PKCS#7 ContentInfo(SignedData); return its signer summary.

    Certificates land in ctx["certs"], signer references (role, issuer, serial,
    summary) in ctx["signers"]; `finish_certificates` resolves both.
    """
    ci = children(buf, ci_tlv)
    sd = children(buf, children(buf, ci[1])[0])
    encap = children(buf, sd[2])
    result = {"content_type": oid(buf, encap[0])}
    if result["content_type"] == "1.3.6.1.4.1.311.2.1.4" and len(encap) > 1:
        spc = children(buf, children(buf, encap[1])[0])
        digest_info = children(buf, spc[1])
        alg = oid(buf, children(buf, digest_info[0])[0])
        result["digest_algorithm"] = OID_NAMES.get(alg, alg)
        result["digest"] = buf[digest_info[1][2]:digest_info[1][3]].hex()
    elif result["content_type"] == "1.2.840.113549.1.9.16.1.4" and len(encap) > 1:
        octets = children(buf, encap[1])[0]
        tst = children(buf, der(buf, octets[2]))
        result["timestamp_time"] = der_time(buf, tst[4])
    rest = sd[3:]
    for t in rest:
        if t[0] == 0xA0:
            for c in children(buf, t):
                try:
                    ctx["certs"].append(x509.load_der_x509_certificate(buf[c[1]:c[3]]))
                except Exception as exc:  # noqa: BLE001
                    ctx["warn"].append(f"unparseable certificate: {exc}")
    signer_infos = [t for t in rest if t[0] == 0x31]
    nested = []
    if signer_infos and children(buf, signer_infos[0]):
        si = children(buf, children(buf, signer_infos[0])[0])
        ref = issuer_serial(buf, si[1])
        if ref:
            result["signer_issuer_serial"] = hx(ref[1])
            ctx["signers"].append((role, *ref, result))
        alg = oid(buf, children(buf, si[2])[0])
        result["signer_digest_algorithm"] = OID_NAMES.get(alg, alg)
        for t in si[3:]:
            if t[0] == 0xA0:
                attrs = attributes(buf, t)
                if OID_SIGNING_TIME in attrs:
                    result["signing_time"] = der_time(buf, attrs[OID_SIGNING_TIME][0])
                for opus in attrs.get(OID_SPC_OPUS, []):
                    for f in children(buf, opus):
                        inner = children(buf, f)
                        if not inner:
                            continue
                        val = buf[inner[0][2]:inner[0][3]]
                        if f[0] == 0xA0:
                            result["program_name"] = (
                                val.decode("utf-16-be", "replace") if inner[0][0] == 0x80
                                else val.decode("latin-1"))
                        elif f[0] == 0xA1 and inner[0][0] == 0x80:
                            result["more_info_url"] = val.decode("latin-1")
            elif t[0] == 0xA1:
                attrs = attributes(buf, t)
                for cs in attrs.get(OID_COUNTERSIG, []):
                    parts = children(buf, cs)
                    ref = issuer_serial(buf, parts[1]) if len(parts) > 1 else None
                    if ref:
                        ctx["signers"].append(("timestamp", *ref, {}))
                    for a in parts:
                        if a[0] == 0xA0:
                            sattrs = attributes(buf, a)
                            if OID_SIGNING_TIME in sattrs:
                                result["countersignature_time"] = der_time(
                                    buf, sattrs[OID_SIGNING_TIME][0])
                for token in attrs.get(OID_RFC3161, []):
                    ts = signed_data(buf, token, "timestamp", ctx)
                    result["countersignature_time"] = ts.get("timestamp_time")
                for n in attrs.get(OID_NESTED, []):
                    nested.append(signed_data(buf, n, "signer", ctx))
    if nested:
        result["nested"] = nested
    return result


def same_cert(c, issuer_der, serial):
    try:
        return c.serial_number == serial and c.issuer.public_bytes() == issuer_der
    except Exception:  # noqa: BLE001 - malformed certificate fields
        return False


def finish_certificates(ctx):
    """Unique certificates with their role; signer summaries get the subject."""
    roles = {}
    for role, issuer_der, serial, summary in ctx["signers"]:
        for c in ctx["certs"]:
            if same_cert(c, issuer_der, serial):
                fp = c.fingerprint(hashes.SHA256())
                if role == "signer" or fp not in roles:
                    roles[fp] = "signer" if role == "signer" else "timestamp-signer"
                if summary is not None and role == "signer":
                    try:
                        summary["signer_subject"] = c.subject.rfc4514_string()
                    except Exception:  # noqa: BLE001
                        pass
                    summary["signer_sha1"] = c.fingerprint(hashes.SHA1()).hex()
                break
    out, seen = [], set()
    for c in ctx["certs"]:
        fp = c.fingerprint(hashes.SHA256())
        if fp in seen:
            continue
        seen.add(fp)
        try:
            cert = describe_cert(c, roles.get(fp, "chain"))
        except Exception as exc:  # noqa: BLE001 - malformed certificate fields
            ctx["warn"].append(f"certificate {fp.hex()}: {type(exc).__name__}: {exc}")
            cert = {"role": roles.get(fp, "chain"), "subject": None, "issuer": None,
                    "sha1": c.fingerprint(hashes.SHA1()).hex(), "sha256": fp.hex(),
                    "extended_key_usage": [], "error": f"{type(exc).__name__}: {exc}"}
        if cert["role"] == "chain" and "time_stamping" in cert["extended_key_usage"]:
            cert["role"] = "timestamp-chain"
        out.append(cert)
    return out


def authenticode_digest(pe, data, cert_off, cert_size, algorithm):
    h = hashlib.new(algorithm)
    cks = pe.OPTIONAL_HEADER.get_file_offset() + 64
    secdir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[4].get_file_offset()
    h.update(data[:cks])
    h.update(data[cks + 4:secdir])
    h.update(data[secdir + 8:cert_off])
    h.update(data[cert_off + cert_size:])
    return h.hexdigest()


def authenticode(pe, data):
    d = pe.OPTIONAL_HEADER.DATA_DIRECTORY[4]
    if not d.VirtualAddress or not d.Size:
        return {"present": False}
    off, size = d.VirtualAddress, d.Size
    out = {
        "present": True,
        "verified": False,
        "note": "signature and certificate chain are NOT verified; "
                "only the Authenticode digest is compared with the file",
        "offset": hx(off),
        "size": size,
        "within_file": off + size <= len(data),
        "at_end_of_file": off + size >= len(data),
        "signatures": [],
        "certificates": [],
        "errors": [],
    }
    ctx = {"certs": [], "signers": [], "warn": out["errors"]}
    pos, end = off, min(off + size, len(data))
    while pos + 8 <= end:
        length = int.from_bytes(data[pos:pos + 4], "little")
        revision = int.from_bytes(data[pos + 4:pos + 6], "little")
        ctype = int.from_bytes(data[pos + 6:pos + 8], "little")
        if length < 8:
            out["errors"].append(f"WIN_CERTIFICATE at {hx(pos)} has length {length}")
            break
        entry = {"offset": hx(pos), "length": length, "revision": hx(revision),
                 "certificate_type": ctype,
                 "certificate_type_name": {1: "X509", 2: "PKCS_SIGNED_DATA",
                                           4: "TS_STACK_SIGNED"}.get(ctype)}
        if ctype == 2:
            body = data[pos + 8:min(pos + length, end)]
            try:
                info = signed_data(body, der(body, 0), "signer", ctx)
                for sig in [info] + info.get("nested", []):
                    alg = sig.get("digest_algorithm")
                    if alg in ("md5", "sha1", "sha256", "sha384", "sha512"):
                        computed = authenticode_digest(pe, data, off, size, alg)
                        sig["digest_computed"] = computed
                        sig["digest_matches"] = computed == sig.get("digest")
                # Keep the summary object itself: finish_certificates fills in
                # the signer subject later.
                entry = entry | info
                info.clear()
                info.update(entry)
                entry = info
            except Exception as exc:  # noqa: BLE001
                out["errors"].append(f"PKCS#7 at {hx(pos)}: {type(exc).__name__}: {exc}")
        out["signatures"].append(entry)
        pos += (length + 7) & ~7
    out["certificates"] = finish_certificates(ctx)
    return out


# --------------------------------------------------------------------------
# anomalies


def anomalies(r, pe, data):
    out = []

    def add(aid, severity, description):
        out.append({"id": aid, "severity": severity, "description": description})

    secs = r.get("sections") or []
    hdr = r.get("headers") or {}
    opt = hdr.get("optional", {})
    fh = hdr.get("file", {})
    t = r["type"]
    for s in secs:
        if "w" in s["permissions"] and "x" in s["permissions"]:
            add("wx_section", "high", f"section {s['name']!r} is writable and executable")
        packer = PACKER_SECTIONS.get(s["name"])
        if packer:
            add("packer_section", "high",
                f"section name {s['name']!r} is typical of {packer}")
        elif s["name"] not in STANDARD_SECTIONS:
            add("nonstandard_section", "low", f"non-standard section name {s['name']!r}")
        if s["entropy"] > 7.2:
            # Resource sections legitimately hold compressed images and help files.
            add("high_entropy_section", "low" if s["name"] == ".rsrc" else "medium",
                f"section {s['name']!r} has entropy {s['entropy']} (packed or encrypted data)")
        if s["raw_size"] == 0 and s["virtual_size"] > 0x10000:
            add("virtual_only_section", "medium" if "x" in s["permissions"] else "low",
                f"section {s['name']!r} has no raw data but {s['virtual_size']} bytes of "
                "virtual size (unpacked at runtime?)")
    beyond = [s["name"] for s in secs if s["raw_end_beyond_file"]]
    if beyond:
        add("section_beyond_eof", "high",
            f"raw data of {len(beyond)} section(s) extends past the end of the file "
            f"(truncated): {', '.join(map(str, beyond))}")
    if not secs:
        add("no_sections", "high", "the file has no sections")
    ep = pe.OPTIONAL_HEADER.AddressOfEntryPoint
    if ep == 0:
        if not t["is_dll"]:
            add("entry_point_zero", "medium", "executable with entry point 0")
    elif secs:
        s = section_of(pe, ep)
        if s is None:
            if ep < pe.OPTIONAL_HEADER.SizeOfHeaders:
                add("entry_point_in_headers", "high", f"entry point {hx(ep)} lies in the PE headers")
            else:
                add("entry_point_outside_sections", "high",
                    f"entry point {hx(ep)} lies outside every section")
        else:
            name = section_name(s)
            if not s.Characteristics & (SCN_EXEC | SCN_CODE):
                add("entry_point_not_executable", "high",
                    f"entry point lies in non-executable section {name!r}")
            if s is pe.sections[-1] and len(pe.sections) > 1:
                add("entry_point_last_section", "medium",
                    f"entry point lies in the last section {name!r}")
            if name not in (".text", "CODE", ".code", "INIT", ".textbss", "PAGE"):
                add("entry_point_unusual_section", "low",
                    f"entry point lies in section {name!r}")
    if opt.get("checksum_valid") is False and pe.OPTIONAL_HEADER.CheckSum != 0:
        add("checksum_mismatch", "medium" if t["is_driver"] else "low",
            f"stored checksum {opt['checksum']} differs from computed {opt['checksum_computed']}")
    ts = pe.FILE_HEADER.TimeDateStamp
    repro = any(d.get("type") == 16 for d in r.get("debug") or [])
    if repro:
        add("reproducible_build", "info",
            "reproducible build: the header timestamp is a content hash, not a date")
    elif ts == 0:
        add("timestamp_zero", "low", "compile timestamp is zero")
    elif ts > NOW + 86400:
        add("timestamp_future", "medium", f"compile timestamp {fh.get('timestamp_utc')} is in the future")
    elif ts < 631152000:
        add("timestamp_ancient", "low", f"compile timestamp {fh.get('timestamp_utc')} predates 1990")
    tls_info = r.get("tls")
    if tls_info and tls_info["callbacks"]:
        add("tls_callbacks", "medium",
            f"{len(tls_info['callbacks'])} TLS callback(s) run before the entry point")
    ov = r.get("overlay")
    if ov and ov.get("size_excluding_signature", 0) > 0:
        add("overlay", "medium" if (ov.get("magic_excluding_signature") or "").startswith("MZ")
            else "low",
            f"{ov['size_excluding_signature']} bytes of overlay data after the last section"
            + (f" ({ov['magic_excluding_signature']})" if ov.get("magic_excluding_signature")
               else ""))
    sig = r.get("authenticode") or {}
    if sig.get("present") and not sig.get("at_end_of_file"):
        add("data_after_signature", "medium",
            "data is appended after the Authenticode signature")
    mismatched = [x for s in sig.get("signatures", []) for x in [s] + s.get("nested", [])
                  if x.get("digest_matches") is False]
    if mismatched:
        add("authenticode_digest_mismatch", "high",
            f"Authenticode digest of {len(mismatched)} signature(s) does not match the file: "
            "modified after signing")
    if sig.get("present") and not sig.get("within_file"):
        add("signature_beyond_eof", "high", "the certificate table extends past the end of the file")
    if sig.get("errors"):
        add("signature_malformed", "medium",
            f"{len(sig['errors'])} problem(s) parsing the Authenticode signature")
    if not t["is_dotnet"]:
        n = sum(len(i["functions"]) for i in r.get("imports") or [])
        import_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[1]
        if n == 0 and import_dir.VirtualAddress and import_dir.Size:
            add("imports_unreadable", "medium",
                "the import directory is set but no imports could be read")
        elif n == 0 and not r.get("exports"):
            add("no_imports", "medium", "no imports (packed or resolves APIs dynamically)")
        elif 0 < n <= 10:
            add("few_imports", "medium", f"only {n} imported function(s) (possibly packed)")
    rich = r.get("rich_header")
    if rich and rich.get("checksum_valid") is False:
        add("rich_header_checksum", "medium", "rich header checksum is invalid (tampered or forged)")
    for res in r.get("resources") or []:
        if res.get("magic", "") and res["magic"].startswith("MZ"):
            add("embedded_pe_resource", "medium",
                f"resource {res['type']}/{res['name']} contains an MZ executable")
        elif res.get("entropy", 0) > 7.2 and res["size"] > 4096 and res["type"] not in (
                "ICON", "BITMAP", "RCDATA") and not res.get("magic"):
            add("high_entropy_resource", "low",
                f"resource {res['type']}/{res['name']} has entropy {res['entropy']}")
    if secs:
        last = pe.sections[-1]
        end = last.VirtualAddress + last.Misc_VirtualSize
        if pe.OPTIONAL_HEADER.SizeOfImage < end:
            add("size_of_image", "medium",
                f"SizeOfImage {pe.OPTIONAL_HEADER.SizeOfImage} is smaller than the end of the "
                f"last section ({end})")
    if len(secs) > 20:
        add("many_sections", "low", f"{len(secs)} sections")
    if r.get("warnings"):
        add("parser_warnings", "low", f"pefile reported {len(r['warnings'])} warning(s)")
    if ERRORS:
        add("parse_errors", "medium", f"{len(ERRORS)} part(s) of the file could not be parsed")
    return out


# --------------------------------------------------------------------------


def overlay(pe, data, sig):
    """Bytes after the headers and every section's raw data."""
    start = max([pe.OPTIONAL_HEADER.SizeOfHeaders] + [
        s.PointerToRawData + s.SizeOfRawData for s in pe.sections if s.SizeOfRawData])
    if start >= len(data):
        return None
    out = blob(data[start:], start)
    extra = data[start:]
    out["contains_signature"] = False
    if sig and sig.get("present"):
        cert_off = int(sig["offset"], 16)
        if start <= cert_off < len(data):
            pre = data[start:cert_off]
            # Zero padding that aligns the table to 8 bytes is not overlay data.
            if len(pre) < 8 and not pre.strip(b"\x00"):
                pre = b""
            extra = pre + data[cert_off + sig["size"]:]
            out["contains_signature"] = True
    out["size_excluding_signature"] = len(extra)
    out["magic_excluding_signature"] = magic(extra) if extra else None
    return out


def entry_point_bytes(pe, data):
    """First 128 file bytes at the entry point, when file data backs it."""
    ep = pe.OPTIONAL_HEADER.AddressOfEntryPoint
    s = pe.get_section_by_rva(ep)
    if s is not None:
        start = s.get_PointerToRawData_adj()
        delta = ep - s.VirtualAddress
        if delta >= s.SizeOfRawData:
            return None
        offset, end = start + delta, start + s.SizeOfRawData
    elif ep < pe.OPTIONAL_HEADER.SizeOfHeaders:
        offset, end = ep, pe.OPTIONAL_HEADER.SizeOfHeaders
    else:
        return None
    if offset >= len(data):
        return None
    return {"rva": hx(ep)} | excerpt(data[:end], offset, 128)


def overlay_bytes(data, ov, sig):
    """First 256 contiguous overlay bytes, the Authenticode table excluded."""
    if not ov or not ov["size_excluding_signature"]:
        return None
    start = int(ov["offset"], 16)
    if not ov["contains_signature"]:
        return excerpt(data, start, 256)
    cert_off = int(sig["offset"], 16)
    pre = data[start:cert_off]
    if len(pre) < 8 and not pre.strip(b"\x00"):
        return excerpt(data, cert_off + sig["size"], 256)
    return excerpt(data[:cert_off], start, 256)


def main():
    if len(sys.argv) != 2:
        print("usage: pe-report <sample>", file=sys.stderr)
        return 2
    path = sys.argv[1]
    with open(path, "rb") as fh:
        data = fh.read()
    try:
        pe = pefile.PE(data=data, fast_load=True)
    except pefile.PEFormatError as exc:
        print(f"pe-report: not a PE file: {exc}", file=sys.stderr)
        return 1
    part("data directories", pe.full_load)

    fh, oh = pe.FILE_HEADER, pe.OPTIONAL_HEADER
    is_dll = bool(fh.Characteristics & 0x2000)
    is_dotnet = bool(oh.DATA_DIRECTORY[14].VirtualAddress) if len(oh.DATA_DIRECTORY) > 14 else False
    is_driver = oh.Subsystem == 1 or (part("is_driver", pe.is_driver) or False)
    r = {
        "tool": {"name": "pe-report", "pefile": pefile.__version__,
                 "cryptography": cryptography.__version__},
        "file": {
            "name": os.path.basename(path),
            "size": len(data),
            "md5": hashlib.md5(data).hexdigest(),
            "sha1": hashlib.sha1(data).hexdigest(),
            "sha256": hashlib.sha256(data).hexdigest(),
            "entropy": entropy(data),
        },
        "type": {
            "format": "PE32+" if pe.PE_TYPE == pefile.OPTIONAL_HEADER_MAGIC_PE_PLUS else "PE32",
            "is_dll": is_dll,
            "is_exe": not is_dll and not is_driver,
            "is_driver": is_driver,
            "is_dotnet": is_dotnet,
            "subsystem": (pefile.SUBSYSTEM_TYPE.get(oh.Subsystem) or str(oh.Subsystem)).replace(
                "IMAGE_SUBSYSTEM_", ""),
        },
    }
    kinds = ["driver" if is_driver else "DLL" if is_dll else "executable"]
    if is_dotnet:
        kinds.append(".NET")
    r["type"]["description"] = f"{r['type']['format']} {' '.join(kinds)} ({r['type']['subsystem']})"
    r["hashes"] = {
        "imphash": part("imphash", pe.get_imphash) or None,
        "exphash": part("exphash", pe.get_exphash) or None if hasattr(pe, "get_exphash") else None,
        "rich_header_hash": part("rich hash", pe.get_rich_header_hash) or None,
    }
    r["headers"] = part("headers", headers, pe, data)
    r["data_directories"] = part("data directories", data_directories, pe)
    r["sections"] = part("sections", sections, pe, len(data))
    r["imports"] = part("imports", imports, pe)
    r["bound_imports"] = part("bound imports", bound_imports, pe)
    r["exports"] = part("exports", exports, pe)
    r["resources"] = part("resources", resources, pe)
    r["version_info"] = part("version info", version_info, pe)
    r["debug"] = part("debug", debug, pe)
    r["tls"] = part("tls", tls, pe)
    r["rich_header"] = part("rich header", rich_header, pe, data)
    r["load_config"] = part("load config", load_config, pe)
    r["dotnet"] = part(".NET header", dotnet, pe) if is_dotnet else None
    r["authenticode"] = part("authenticode", authenticode, pe, data)
    r["overlay"] = part("overlay", overlay, pe, data, r["authenticode"])
    r["entry_point_bytes"] = part("entry point bytes", entry_point_bytes, pe, data)
    r["overlay_bytes"] = part("overlay bytes", overlay_bytes, data, r["overlay"], r["authenticode"])
    suspicious = collections.defaultdict(list)
    for imp in r["imports"] or []:
        for f in imp["functions"]:
            group = API_GROUP.get(f["name"] or "")
            if group:
                suspicious[group].append(f"{imp['dll']}!{f['name']}")
    r["suspicious_imports"] = [{"group": g, "functions": sorted(set(f))}
                               for g, f in sorted(suspicious.items())]
    r["warnings"] = list(pe.get_warnings())
    r["anomalies"] = part("anomalies", anomalies, r, pe, data) or []
    r["errors"] = ERRORS
    json_out(r)
    return 0


def json_out(doc):
    import json
    json.dump(doc, sys.stdout, ensure_ascii=False, separators=(",", ":"))
    sys.stdout.write("\n")


if __name__ == "__main__":
    sys.exit(main())
