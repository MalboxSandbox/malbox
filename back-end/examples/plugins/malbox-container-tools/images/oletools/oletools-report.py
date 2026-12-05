#!/usr/bin/env python3
"""Run the oletools suite on one document and print a single JSON document.

Usage: oletools-report [--artifacts DIR] SAMPLE

Covers ftguess (container type), oleid (risk indicators), msoffcrypto
(encryption; decrypts with the well-known default passwords such as
"VelvetSweatshop"), olevba (VBA modules, keyword/IOC analysis, decoded
strings, XLM macros, P-code and VBA stomping), mraptor, msodde (DDE links and
suspicious fields), oleobj (external relationships, customUI, embedded OLE
objects and packages), rtfobj (RTF objects) and the OLE / OOXML document
properties. Embedded objects and decrypted documents are written below
--artifacts.

Exit status 0 when the analysis ran (problems of single modules are listed in
"errors"/"warnings"); 2 when the sample cannot be read at all.
"""

import argparse
import contextlib
import datetime
import hashlib
import ipaddress
import logging
import os
import re
import signal
import sys
import tempfile
import xml.etree.ElementTree as ET
import zipfile
from importlib import metadata as importlib_metadata
from urllib.parse import urlsplit

import json

# --- logging: collect oletools warnings instead of printing them ------------

WARNINGS = []
MAX_WARNINGS = 200


class _Collector(logging.Handler):
    def emit(self, record):
        try:
            msg = "%s: %s" % (record.name, record.getMessage())
        except Exception:  # broken format args inside a library
            msg = "%s: %s" % (record.name, record.msg)
        # olevba parses OOXML VBA projects from memory and warns that it cannot
        # check them for stomping; the top-level parser checks the file on disk.
        if "VBA stomping cannot be detected for files in memory" in msg:
            return
        # Raised by the encryption check probing every non-OLE file.
        if msg == "olefile: not an OLE2 structured storage file":
            return
        if msg not in WARNINGS and len(WARNINGS) < MAX_WARNINGS:
            WARNINGS.append(msg)


logging.root.handlers[:] = [_Collector(level=logging.WARNING)]
logging.root.setLevel(logging.WARNING)

import olefile  # noqa: E402
from oletools import crypto, ftguess, mraptor, msodde, oleid, oleobj, olevba, rtfobj  # noqa: E402
from oletools import oleform, xls_parser  # noqa: E402
from oletools.common.clsid import KNOWN_CLSIDS  # noqa: E402
from oletools.common.codepages import codepage2codec  # noqa: E402
from oletools.ooxml import XmlParser  # noqa: E402
from oletools.ppt_record_parser import is_ppt  # noqa: E402


def _unsilence_oletools_loggers():
    """oletools creates its loggers with level CRITICAL+1; let warnings reach
    the collector on the root logger."""
    for logger in list(logging.root.manager.loggerDict.values()):
        if isinstance(logger, logging.Logger):
            logger.setLevel(logging.NOTSET)
            logger.propagate = True


_unsilence_oletools_loggers()

ERRORS = []

#: Time budget for olevba's VBA-expression deobfuscation (pyparsing, can be
#: very slow on heavily obfuscated macros); on timeout the scan reruns without.
DEOBFUSCATE_SECS = 60
#: Cap on the P-code disassembly kept in the output.
MAX_PCODE_CHARS = 1_000_000
#: Smallest non-OLE RTF object data dumped as an artifact.
MIN_RAW_OBJECT = 32
#: Cap on XML parts read for document properties.
MAX_PROPS_BYTES = 4 * 1024 * 1024
#: Executables and scripts started by DDE links that make a link a clear attack.
LOLBIN_RE = re.compile(
    r"(?i)\b(cmd|powershell|pwsh|mshta|wscript|cscript|rundll32|regsvr32|certutil|bitsadmin|"
    r"msiexec|schtasks|wmic|conhost|forfiles|msbuild|installutil|regasm|regsvcs|curl|"
    r"bash|scrobj)(\.exe|\.dll)?\b"
)
URL_IN_TEXT_RE = re.compile(r"(?i)\b(?:https?|ftp)://[^\s\"'<>|\\^`{}]+")
REMOTE_TARGET_RE = re.compile(r"(?i)^(?:mhtml:)?(?:https?|ftp)://|^\\\\|^file:/*\\\\|^file://[^/]")
EXECUTABLE_EXT_RE = rtfobj.re_executable_extensions


def error(module, exc):
    msg = exc if isinstance(exc, str) else "%s: %s" % (type(exc).__name__, exc)
    ERRORS.append({"module": module, "message": msg})


def text(value, codec="utf-8"):
    """JSON-safe text for a str/bytes/other value."""
    if value is None:
        return None
    if isinstance(value, bytes):
        try:
            return value.decode(codec)
        except (UnicodeDecodeError, LookupError):
            return value.decode("latin-1")
    return str(value)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def parse_host(target):
    """Host of a URL or UNC path, and whether it is an IPv4 address or a domain."""
    t = target.strip()
    if t.lower().startswith("mhtml:"):
        t = t[6:]
        t = t.split("!", 1)[0]
    host = None
    if t.startswith("\\\\"):
        host = t[2:].split("\\", 1)[0].split("@", 1)[0]
    elif re.match(r"(?i)^file:/*\\\\", t):
        host = re.sub(r"(?i)^file:/*\\\\", "", t).split("\\", 1)[0]
    else:
        try:
            host = urlsplit(t).hostname
        except ValueError:
            host = None
    if not host:
        return None, None
    host = host.strip("[]").rstrip(".").lower()
    try:
        ip = ipaddress.ip_address(host)
        return host, ("ipv4" if ip.version == 4 else "ipv6")
    except ValueError:
        pass
    if re.fullmatch(r"(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z][a-z0-9-]{1,62}", host):
        return host, "domain"
    return host, None


def url_record(url):
    host, kind = parse_host(url)
    return {"url": url, "host": host, "host_kind": kind}


# --- artifacts ---------------------------------------------------------------


class Artifacts:
    def __init__(self, directory):
        self.dir = directory
        self.items = []
        self._names = set()

    def save(self, hint, data, source):
        """Write `data` below the artifact dir; return the record or None."""
        if self.dir is None or data is None:
            return None
        base = oleobj.sanitize_filename(hint or "", max_len=120).strip(" .") or "object"
        name = base
        n = 1
        while name.lower() in self._names:
            n += 1
            stem, dot, ext = base.rpartition(".")
            name = "%s_%d.%s" % (stem, n, ext) if dot and stem else "%s_%d" % (base, n)
        self._names.add(name.lower())
        os.makedirs(self.dir, exist_ok=True)
        with open(os.path.join(self.dir, name), "wb") as fh:
            fh.write(data)
        rec = {"name": name, "size": len(data), "sha256": sha256(data), "source": source}
        self.items.append(rec)
        return rec


# --- file type / encryption -------------------------------------------------


def file_type(path):
    ftg = ftguess.FileTypeGuesser(filepath=path)
    try:
        ft = ftg.ftype
        return {
            "name": ft.name,
            "longname": ft.longname,
            "container": ftg.container,
            "application": ftg.application,
            "filetype": ftg.filetype,
            "extensions": list(ft.extensions),
            "content_types": list(ft.content_types),
            "puid": ft.PUID,
            "root_clsid": ftg.root_clsid,
            "root_clsid_name": ftg.root_clsid_name,
            "may_contain_vba": ft.may_contain_vba,
            "may_contain_xlm": ft.may_contain_xlm,
            "may_contain_ole": ft.may_contain_ole,
        }, ftg
    finally:
        ftg.close()


def decrypt(path, artifacts, sample_name):
    """Encryption status of `path`; decrypts nested layers with the default
    passwords. Returns (record, path to analyse)."""
    rec = {"encrypted": False, "decrypted": False, "password": None, "layers": 0,
           "tried_passwords": list(crypto.DEFAULT_PASSWORDS), "error": None, "artifact": None}
    try:
        rec["encrypted"] = bool(crypto.is_encrypted(path))
    except Exception as exc:
        rec["error"] = "%s: %s" % (type(exc).__name__, exc)
        return rec, path
    current = path
    while rec["layers"] < crypto.MAX_NESTING_DEPTH:
        try:
            if rec["layers"] and not crypto.is_encrypted(current):
                break
        except Exception:
            break
        if not rec["layers"] and not rec["encrypted"]:
            break
        out = None
        try:
            for password in crypto.DEFAULT_PASSWORDS:
                out = crypto.decrypt(current, [password])
                if out:
                    rec["password"] = password
                    break
        except Exception as exc:
            rec["error"] = "%s: %s" % (type(exc).__name__, exc)
            break
        if not out:
            rec["error"] = "none of the default passwords decrypts the document"
            break
        rec["layers"] += 1
        rec["decrypted"] = True
        current = out
    if rec["decrypted"]:
        with open(current, "rb") as fh:
            saved = artifacts.save("decrypted_" + sample_name, fh.read(), "msoffcrypto")
        rec["artifact"] = saved["name"] if saved else None
    return rec, current


# --- oleid --------------------------------------------------------------------


def run_oleid(path):
    out = []
    indicators = oleid.OleID(filename=path).check()
    codec = "utf-8"
    for ind in indicators:
        if ind.id == "codepage" and ind.value:
            with contextlib.suppress(ValueError):
                codec = codepage2codec(int(str(ind.value).split(":", 1)[0]))
    for ind in indicators:
        value = ind.value
        if isinstance(value, bytes):
            value = text(value, codec)
        out.append({
            "id": ind.id,
            "name": text(ind.name),
            "value": "" if value is None else str(value),
            "risk": ind.risk,
            "description": text(ind.description) or "",
        })
    return out


# --- olevba / mraptor ----------------------------------------------------------


class _Timeout(Exception):
    pass


@contextlib.contextmanager
def time_limit(seconds):
    def handler(signum, frame):
        raise _Timeout()

    old = signal.signal(signal.SIGALRM, handler)
    signal.alarm(seconds)
    try:
        yield
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, old)


IOC_TYPES = {"URL": "url", "IPv4 address": "ipv4", "E-mail address": "email",
             "Executable file name": "executable"}


def run_olevba(path, ftype):
    res = {
        "parser_type": None, "vba_macros": False, "xlm_macros": False, "modules": [],
        "analysis": [], "iocs": [], "decoded_strings": [], "counts": {}, "xlm": [],
        "xlm_macrosheets": [], "stomping": False, "pcode": "", "pcode_truncated": False,
        "forms": [], "form_strings": [], "deobfuscation": "full",
    }
    mr = {"result": "No Macro", "flags": "---", "autoexec": False, "write": False,
          "execute": False, "suspicious": False, "matches": [], "autoexec_match": None,
          "write_match": None, "execute_match": None}
    if ftype["filetype"] == ftguess.FTYPE.RTF:
        return res, mr
    try:
        vp = olevba.VBA_Parser(path, relaxed=True)
    except olevba.FileOpenError as exc:
        res["parser_type"] = None
        res["unsupported"] = str(exc)
        return res, mr
    try:
        res["parser_type"] = vp.type
        res["vba_macros"] = bool(vp.detect_vba_macros())
        try:
            res["xlm_macros"] = bool(vp.detect_xlm_macros())
        except Exception as exc:
            error("olevba.xlm", exc)
        for subfile, stream_path, vba_filename, code in vp.extract_all_macros():
            code = text(code) or ""
            if (subfile, vba_filename) == ("xlm_macro", "xlm_macro.txt"):
                continue  # XLM lines are reported separately from vp.xlm_macros
            if (subfile, vba_filename) == ("VBA P-code", "VBA_P-code.txt"):
                continue  # P-code is reported separately
            res["modules"].append({
                "subfile": text(subfile),
                "stream_path": text(stream_path),
                "vba_filename": text(vba_filename),
                "lines": len(code.splitlines()),
                "size": len(code),
                "sha256": sha256(code.encode("utf-8", "surrogatepass")),
                "code": code,
            })
        res["xlm"] = [text(line) for line in (vp.xlm_macros or [])]
        if res["vba_macros"] or res["xlm_macros"]:
            try:
                with time_limit(DEOBFUSCATE_SECS):
                    results = vp.analyze_macros(show_decoded_strings=True, deobfuscate=True)
            except _Timeout:
                res["deobfuscation"] = "timeout"
                vp.analysis_results = None
                results = vp.analyze_macros(show_decoded_strings=True, deobfuscate=False)
            for kw_type, keyword, description in results or []:
                kw_type, keyword, description = text(kw_type), text(keyword), text(description)
                if kw_type in ("AutoExec", "Suspicious"):
                    res["analysis"].append({"type": kw_type, "keyword": keyword, "description": description})
                elif kw_type == "IOC":
                    base, _, obf = description.partition(" (obfuscation: ")
                    ioc = {"type": base, "kind": IOC_TYPES.get(base, "other"), "value": keyword,
                           "obfuscation": obf.rstrip(")") or None}
                    if ioc["kind"] == "url":
                        ioc["host"], ioc["host_kind"] = parse_host(keyword)
                    res["iocs"].append(ioc)
                    res["analysis"].append({"type": kw_type, "keyword": keyword, "description": description})
                else:
                    res["decoded_strings"].append({"type": kw_type, "decoded": keyword, "encoded": description,
                                                   "printable": bool(olevba.is_printable(keyword))})
            res["counts"] = {
                "macros": vp.nb_macros, "autoexec": vp.nb_autoexec, "suspicious": vp.nb_suspicious,
                "iocs": vp.nb_iocs, "hex_strings": vp.nb_hexstrings,
                "base64_strings": vp.nb_base64strings, "dridex_strings": vp.nb_dridexstrings,
                "vba_strings": vp.nb_vbastrings,
            }
            try:
                for subfile, stream_path, s in vp.extract_form_strings():
                    res["form_strings"].append({"subfile": text(subfile), "stream_path": text(stream_path),
                                                "string": text(s)})
            except Exception as exc:
                error("olevba.forms", exc)
            try:
                for subfile, storage, var in vp.extract_form_strings_extended():
                    row = {"subfile": text(subfile), "storage": text(storage)}
                    for key in ("name", "caption", "value", "tag", "control_tip_text", "group_tip", "id"):
                        if var.get(key) is not None:
                            row[key] = text(var.get(key))
                    res["forms"].append(row)
            except Exception as exc:
                error("olevba.forms", exc)
        try:
            res["stomping"] = bool(vp.detect_vba_stomping())
            pcode = text(vp.pcodedmp_output) or ""
            if len(pcode) > MAX_PCODE_CHARS:
                pcode, res["pcode_truncated"] = pcode[:MAX_PCODE_CHARS], True
            res["pcode"] = pcode if res["vba_macros"] else ""
        except Exception as exc:
            error("olevba.pcode", exc)
        if res["vba_macros"]:
            m = mraptor.MacroRaptor(vp.get_vba_code_all_modules())
            m.scan()
            mr.update({
                "result": "SUSPICIOUS" if m.suspicious else "Macro OK", "flags": m.get_flags(),
                "autoexec": m.autoexec, "write": m.write, "execute": m.execute,
                "suspicious": m.suspicious, "matches": [text(x) for x in m.matches],
                "autoexec_match": text(m.autoexec_match), "write_match": text(m.write_match),
                "execute_match": text(m.execute_match),
            })
    finally:
        vp.close()
    return res, mr


def xlm_macrosheets(path):
    """OOXML macro sheet parts (olevba only extracts XLM from OLE .xls)."""
    found = []
    with zipfile.ZipFile(path) as zf:
        ctypes = {}
        if "[Content_Types].xml" in zf.namelist():
            info = zf.getinfo("[Content_Types].xml")
            if info.file_size <= MAX_PROPS_BYTES:
                root = ET.fromstring(zf.read(info))
                for el in root:
                    part = el.get("PartName")
                    if part:
                        ctypes[part.lstrip("/").lower()] = el.get("ContentType", "")
        for name in zf.namelist():
            ct = ctypes.get(name.lower(), "")
            if "macrosheet" in name.lower() or "macrosheet" in ct.lower():
                found.append({"part": name, "content_type": ct})
    return found


# --- msodde ------------------------------------------------------------------------


def xls_links(path):
    """msodde.process_xls, keeping the link type: SupBook records are DDE/OLE
    links or plain external workbook references."""
    links = []
    xls_file = xls_parser.XlsFile(path)
    try:
        for stream in xls_file.iter_streams():
            if not isinstance(stream, xls_parser.WorkbookStream):
                continue
            for record in stream.iter_records():
                if not isinstance(record, xls_parser.XlsRecordSupBook):
                    continue
                kind = record.support_link_type
                if kind in (xls_parser.XlsRecordSupBook.LINK_TYPE_OLE_DDE,
                            xls_parser.XlsRecordSupBook.LINK_TYPE_EXTERNAL):
                    links.append((record.virt_path.replace("\u0003", " "),
                                  kind == xls_parser.XlsRecordSupBook.LINK_TYPE_OLE_DDE))
    finally:
        xls_file.close()
    return links


def run_msodde(path, ftype):
    """DDE links and suspicious fields; returns the parser used and the fields."""
    if ftype["container"] == ftguess.CONTAINER.OLE:
        if xls_parser.is_xls(path):
            kind = "xls"
        elif is_ppt(path):
            return {"parser": "ppt", "fields": []}
        else:
            kind = "doc"
    elif ftype["filetype"] == ftguess.FTYPE.RTF:
        kind = "rtf"
    elif ftype["container"] == ftguess.CONTAINER.OpenXML:
        kind = "ooxml"
    else:
        kind = "xml/csv"
    word_like = kind in ("doc", "rtf") or ftype["application"] == ftguess.APP.MSWORD
    if kind == "xls":
        found = xls_links(path)
    else:
        raw = msodde.process_file(path, msodde.FIELD_FILTER_BLACKLIST) or ""
        # Word fields are DDE only with a DDE/DDEAUTO keyword; every link the
        # Excel/CSV parsers return is a DDE link.
        found = [(line, None if word_like else True) for line in raw.splitlines()]
    fields = []
    for line, dde in found:
        field = line.strip()
        if not field:
            continue
        m = msodde.FIELD_DDE_REGEX.match(field)
        is_dde = bool(m) if dde is None else dde
        command = None
        if m:
            command = field[m.end():].strip()
        elif is_dde:
            command = field
        fields.append({"field": field, "is_dde": is_dde, "command": command,
                       "urls": [url_record(u) for u in dict.fromkeys(URL_IN_TEXT_RE.findall(field))],
                       "lolbin": bool(command and LOLBIN_RE.search(command))})
    return {"parser": kind, "fields": fields}


# --- oleobj: OOXML relationships, customUI, embedded objects ------------------------


def run_relationships(path):
    rels, custom_ui = [], []
    parser = XmlParser(path)
    for subfile, elem, _ in parser.iter_xml(None, False, oleobj.OOXML_RELATIONSHIP_TAG):
        if elem.attrib.get("TargetMode") != "External":
            continue
        rel_type = elem.attrib.get("Type", "").rsplit("/", 1)[-1]
        target = elem.attrib.get("Target", "")
        remote = bool(REMOTE_TARGET_RE.match(target.strip()))
        host, host_kind = parse_host(target) if remote else (None, None)
        rels.append({
            "part": text(subfile), "id": elem.attrib.get("Id"), "type": rel_type, "target": target,
            "flagged_by_oleobj": rel_type in oleobj.BLACKLISTED_RELATIONSHIP_TYPES,
            "remote": remote, "host": host, "host_kind": host_kind,
            "remote_template": remote and rel_type == "attachedTemplate",
            "mhtml": target.strip().lower().startswith("mhtml:"),
        })
    parser = XmlParser(path)
    for onload in oleobj.find_customUI(parser):
        custom_ui.append(text(onload))
    return rels, custom_ui


def clsid_desc(clsid):
    if not clsid:
        return None
    return KNOWN_CLSIDS.get(clsid.upper())


def iter_ole_containers(path, ftype):
    """(source, OleFileIO) for the sample and every OLE file inside it."""
    with open(path, "rb") as fh:
        head = fh.read(len(olefile.MAGIC))
    # olefile/oleobj treat bytes shorter than 1536 as a file name: pass the path.
    if head == olefile.MAGIC:
        if is_ppt(path):
            for ole in oleobj.find_ole_in_ppt(path):
                yield "ppt ExOleObjStg record", ole
        ole = olefile.OleFileIO(path)
        try:
            yield "sample", ole
        finally:
            ole.close()
    elif zipfile.is_zipfile(path):
        parser = XmlParser(path)
        for _ in parser.iter_xml():
            pass
        for subfile, _, handle in parser.iter_non_xml():
            head = handle.read(len(olefile.MAGIC))
            if head != olefile.MAGIC:
                continue
            handle.seek(0)
            try:
                ole = olefile.OleFileIO(handle)
            except OSError as exc:
                error("oleobj", "%s: %s" % (subfile, exc))
                continue
            try:
                yield text(subfile), ole
            finally:
                ole.close()


def run_oleobj(path, ftype, artifacts):
    """Embedded OLE objects (storages with a CLSID) and OLE packages."""
    objects, packages, parts = [], [], []
    for source, ole in iter_ole_containers(path, ftype):
        root_clsid = ole.root.clsid if ole.root is not None else ""
        if source != "sample" and root_clsid:
            objects.append({"source": source, "storage": "/", "clsid": root_clsid,
                            "clsid_desc": clsid_desc(root_clsid)})
        if "vbaproject" in source.lower():
            continue  # VBA project storages are forms/controls, not embedded objects
        for entry in ole.listdir(streams=False, storages=True):
            if entry[0] in ("Macros", "_VBA_PROJECT_CUR", "VBA"):
                continue
            storage = "/".join(entry)
            clsid = ole.getclsid(entry)
            if clsid and clsid != "00000000-0000-0000-0000-000000000000":
                objects.append({"source": source, "storage": storage, "clsid": clsid,
                                "clsid_desc": clsid_desc(clsid)})
        for entry in ole.listdir():
            if entry[-1].lower() != "\x01ole10native":
                continue
            stream_path = "/".join(entry).replace("\x01", "\\x01")
            try:
                data = ole.openstream(entry).read()
                pkg = oleobj.OleNativeStream(data)
            except Exception as exc:
                error("oleobj", "%s %s: not an OLE 1.0 native stream (%s)" % (source, stream_path, exc))
                continue
            rec = {
                "source": source, "stream_path": stream_path,
                "filename": text(pkg.filename) or "", "src_path": text(pkg.src_path) or "",
                "temp_path": text(pkg.temp_path) or "", "is_link": bool(pkg.is_link),
                "size": pkg.actual_size or 0, "sha256": None, "artifact": None,
                "executable": False,
            }
            exts = [os.path.splitext(p.replace("\\", "/"))[1] for p in
                    (rec["filename"], rec["src_path"], rec["temp_path"]) if p]
            rec["executable"] = any(EXECUTABLE_EXT_RE.match(e) for e in exts)
            if not pkg.is_link and pkg.data is not None:
                payload = bytes(pkg.data)
                rec["sha256"] = sha256(payload)
                hint = next(oleobj.get_sane_embedded_filenames(
                    rec["filename"], rec["src_path"], rec["temp_path"], 120, len(packages) + 1))
                saved = artifacts.save(hint, payload, "oleobj package %s:%s" % (source, stream_path))
                rec["artifact"] = saved["name"] if saved else None
            packages.append(rec)
    if zipfile.is_zipfile(path):
        # Non-OLE embedded parts (e.g. a .docx or .xlsx inside the document).
        with zipfile.ZipFile(path) as zf:
            for info in zf.infolist():
                low = info.filename.lower()
                if "/embeddings/" not in low or info.is_dir():
                    continue
                with zf.open(info) as fh:
                    head = fh.read(len(olefile.MAGIC))
                if head == olefile.MAGIC:
                    continue  # handled as OLE container above
                data = zf.read(info)
                saved = artifacts.save(os.path.basename(info.filename), data,
                                       "ooxml embedding %s" % info.filename)
                parts.append({"part": info.filename, "size": len(data), "sha256": sha256(data),
                              "artifact": saved["name"] if saved else None})
    return objects, packages, parts


# --- rtfobj --------------------------------------------------------------------


def run_rtfobj(path, artifacts):
    with open(path, "rb") as fh:
        data = fh.read()
    parser = rtfobj.RtfObjParser(data)
    parser.parse()
    out = []
    for index, obj in enumerate(parser.objects):
        rec = {
            "index": index, "start": "0x%08X" % obj.start,
            "end": None if obj.end is None else "0x%08X" % obj.end,
            "raw_size": len(obj.rawdata or b""), "is_ole": bool(obj.is_ole),
            "format_id": obj.format_id, "format": None, "class_name": None, "data_size": obj.oledata_size,
            "is_package": bool(obj.is_package), "filename": None, "src_path": None, "temp_path": None,
            "file_type": None, "clsid": obj.clsid, "clsid_desc": obj.clsid_desc,
            "executable": False, "modified_extension": False, "equation_editor": False,
            "ole2link": False, "urls": [], "sha256": None, "artifact": None,
        }
        if obj.is_ole:
            rec["format"] = {oleobj.OleObject.TYPE_EMBEDDED: "embedded",
                             oleobj.OleObject.TYPE_LINKED: "linked"}.get(obj.format_id, "unknown")
            class_name = (obj.class_name or b"").rstrip(b"\x00")
            rec["class_name"] = text(class_name, "latin-1")
            low = class_name.lower()
            rec["equation_editor"] = low.startswith(b"equation.3") or (
                "Equation" in (obj.clsid_desc or "") and "CVE" in (obj.clsid_desc or ""))
            if class_name == b"OLE2Link":
                rec["ole2link"] = True
                words = [w.decode("utf-16le") for w in
                         re.findall(b"(?:[\x20-\x7e]\x00){3,}", obj.oledata or b"")]
                urls = sorted({w for w in words if "http" in w})
                rec["urls"] = [url_record(u) for u in urls]
            if obj.is_package:
                rec["filename"] = text(obj.filename) or ""
                rec["src_path"] = text(obj.src_path) or ""
                rec["temp_path"] = text(obj.temp_path) or ""
                file_ext = os.path.splitext(rec["filename"])[1]
                temp_ext = os.path.splitext(rec["temp_path"])[1]
                rec["modified_extension"] = file_ext != temp_ext
                rec["executable"] = bool(EXECUTABLE_EXT_RE.match(file_ext) or EXECUTABLE_EXT_RE.match(temp_ext))
                rec["file_type"] = obj.ftg.ftype.name if obj.ftg is not None else None
                payload = obj.olepkgdata
                hint = rec["filename"] or "rtf_object_%08X.noname" % obj.start
            elif obj.oledata_size is not None and obj.oledata is not None:
                payload = obj.oledata
                ext = "doc" if low.startswith(b"word") else "package" if low.startswith(b"package") else "bin"
                hint = "rtf_object_%08X.%s" % (obj.start, ext)
            else:
                payload, hint = None, None
        else:
            # Same floor as rtfobj's legacy API: shorter blobs are parser noise.
            payload = obj.rawdata if obj.rawdata and len(obj.rawdata) >= MIN_RAW_OBJECT else None
            hint = "rtf_object_%08X.raw" % obj.start
        if payload is not None:
            rec["sha256"] = sha256(payload)
            saved = artifacts.save(hint, bytes(payload), "rtfobj object %d" % index)
            rec["artifact"] = saved["name"] if saved else None
        out.append(rec)
    return out


# --- metadata ---------------------------------------------------------------------


def jsonable(value, codec):
    if isinstance(value, bytes):
        return text(value, codec)
    if isinstance(value, (datetime.datetime, datetime.date)):
        return value.isoformat()
    if isinstance(value, (bool, int, float, str)) or value is None:
        return value
    if isinstance(value, (list, tuple)):  # e.g. heading_pairs, titles_of_parts
        return ", ".join(str(jsonable(v, codec)) for v in value)
    return str(value)


def ole_metadata(path):
    with olefile.OleFileIO(path) as ole:
        meta = ole.get_metadata()
    codec = "utf-8"
    if meta.codepage:
        codec = codepage2codec(meta.codepage)
    summary, docsum = {}, {}
    for target, attribs, cp in ((summary, meta.SUMMARY_ATTRIBS, meta.codepage),
                                (docsum, meta.DOCSUM_ATTRIBS, meta.codepage_doc)):
        attr_codec = codepage2codec(cp) if cp else codec
        for attr in attribs:
            value = getattr(meta, attr, None)
            if value is None:
                continue
            if attr == "thumbnail":
                target[attr] = "<%d bytes>" % len(value) if isinstance(value, bytes) else str(value)
                continue
            target[attr] = jsonable(value, attr_codec)
    out = {}
    if summary:
        out["summary_information"] = summary
    if docsum:
        out["document_summary_information"] = docsum
    return out


def _local(tag):
    return tag.rsplit("}", 1)[-1]


def ooxml_properties(path):
    out = {}
    with zipfile.ZipFile(path) as zf:
        names = {n.lower(): n for n in zf.namelist()}
        for key, part in (("core", "docprops/core.xml"), ("app", "docprops/app.xml"),
                          ("custom", "docprops/custom.xml")):
            name = names.get(part)
            if not name or zf.getinfo(name).file_size > MAX_PROPS_BYTES:
                continue
            root = ET.fromstring(zf.read(name))
            props = {}
            for child in root:
                if key == "custom":
                    label = child.get("name") or _local(child.tag)
                    value = "".join(child.itertext()).strip()
                else:
                    label = _local(child.tag)
                    if len(child):
                        value = "; ".join(t.strip() for t in child.itertext() if t.strip())
                    else:
                        value = (child.text or "").strip()
                if value:
                    props[label] = value
            if props:
                out[key] = props
    return out


# --- main ---------------------------------------------------------------------------


def versions():
    out = {}
    for dist in ("oletools", "olefile", "msoffcrypto-tool", "pcodedmp", "pyparsing"):
        try:
            out[dist] = importlib_metadata.version(dist)
        except importlib_metadata.PackageNotFoundError:
            out[dist] = None
    return out


def guarded(module, func, default):
    try:
        return func()
    except Exception as exc:
        error(module, exc)
        return default


def analyse(sample, artifact_dir):
    with open(sample, "rb") as fh:
        data = fh.read()
    sample_name = os.path.basename(sample)
    artifacts = Artifacts(artifact_dir)
    doc = {
        "tool": "oletools-report",
        "versions": versions(),
        "file": {"name": sample_name, "size": len(data), "sha256": sha256(data)},
    }
    del data
    doc["type"], _ = file_type(sample)
    enc, target = decrypt(sample, artifacts, sample_name)
    doc["encryption"] = enc
    doc["oleid"] = guarded("oleid", lambda: run_oleid(sample), [])
    if target != sample:
        doc["type_decrypted"], _ = guarded("ftguess", lambda: file_type(target), (None, None))
        doc["oleid_decrypted"] = guarded("oleid", lambda: run_oleid(target), [])
    ftype = doc.get("type_decrypted") or doc["type"]

    doc["vba"], doc["mraptor"] = guarded("olevba", lambda: run_olevba(target, ftype), ({}, {}))
    is_zip = zipfile.is_zipfile(target)
    if is_zip:
        doc.setdefault("vba", {})["xlm_macrosheets"] = guarded(
            "olevba.xlm", lambda: xlm_macrosheets(target), [])
    doc["dde"] = guarded("msodde", lambda: run_msodde(target, ftype), {"parser": None, "fields": []})
    if is_zip or ftype["container"] in (ftguess.CONTAINER.OpenXML, ftguess.CONTAINER.FlatOPC):
        doc["external_relationships"], doc["custom_ui"] = guarded(
            "oleobj.relationships", lambda: run_relationships(target), ([], []))
    else:
        doc["external_relationships"], doc["custom_ui"] = [], []
    doc["ole_objects"], doc["packages"], doc["embedded_parts"] = guarded(
        "oleobj", lambda: run_oleobj(target, ftype, artifacts), ([], [], []))
    if ftype["filetype"] == ftguess.FTYPE.RTF:
        doc["rtf_objects"] = guarded("rtfobj", lambda: run_rtfobj(target, artifacts), [])
    else:
        doc["rtf_objects"] = []
    metadata = {}
    if olefile.isOleFile(target):
        metadata.update(guarded("olemeta", lambda: ole_metadata(target), {}))
    if is_zip:
        metadata.update({"ooxml_" + k: v for k, v in
                         guarded("ooxml.properties", lambda: ooxml_properties(target), {}).items()})
    doc["metadata"] = metadata
    doc["artifacts"] = artifacts.items
    doc["errors"] = ERRORS
    doc["warnings"] = WARNINGS
    if target != sample:
        with contextlib.suppress(OSError):
            os.unlink(target)
    return doc


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--artifacts", help="directory for extracted objects")
    ap.add_argument("sample")
    args = ap.parse_args()
    if not os.path.isfile(args.sample):
        print("oletools-report: %s is not a readable file" % args.sample, file=sys.stderr)
        return 2
    real_stdout = sys.stdout
    # oletools and pcodedmp print progress to stdout; keep stdout for the JSON.
    sys.stdout = sys.stderr
    tempfile.tempdir = os.environ.get("TMPDIR", "/tmp")
    try:
        doc = analyse(args.sample, args.artifacts)
    except OSError as exc:
        print("oletools-report: cannot read %s: %s" % (args.sample, exc), file=sys.stderr)
        return 2
    finally:
        sys.stdout = real_stdout
    # Lone surrogates (undecodable bytes in macros) would make invalid UTF-8.
    out = json.dumps(doc, ensure_ascii=False, separators=(",", ":"))
    real_stdout.buffer.write(out.encode("utf-8", "replace") + b"\n")
    real_stdout.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main())
