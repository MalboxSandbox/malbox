#!/usr/bin/env python3
"""pdf-report: PDF triage for malbox-container-tools.

Combines Didier Stevens' pdfid (keyword triage, %%EOF and entropy) with a
pikepdf/qpdf structural walk (actions, JavaScript, embedded files, forms,
metadata). Prints one JSON document on stdout and extracts scripts, embedded
files and XFA to the artifacts directory.

Usage: pdf-report <sample.pdf> <artifacts-dir>

Raw byte excerpts (base64, standard alphabet; offsets are integer file offsets
like `file.header_offset`), each {offset, size, total_size, bytes_b64} with
`size` the excerpt length and `total_size` the whole region's length:
  file.before_header_bytes: first 256 bytes before the %PDF header; absent when
      the header is at offset 0 or missing.
  file.after_eof_bytes: first 256 bytes after the last %%EOF (line breaks right
      after the marker skipped); absent when nothing follows it.
"""

import base64
import hashlib
import html
import importlib.metadata
import ipaddress
import json
import os
import re
import sys
import urllib.parse
import warnings
from collections import Counter, defaultdict

import magic
import pikepdf
from pdfid import pdfid as pdfid_mod
from pikepdf import Array, Dictionary, Name, Stream, String

# Caps keeping the JSON (and the report built from it) bounded. Artifacts are
# always written in full.
MAX_CODE_CHARS = 512 * 1024  # per script in the JSON
MAX_CODE_TOTAL = 8 * 1024 * 1024  # all scripts in the JSON
MAX_ACTIONS = 10000
MAX_FIELDS = 5000
MAX_URIS = 5000
MAX_VALUE_CHARS = 300
WALK_DEPTH = 64
RESOLVE_DEPTH = 12
MIN_SLACK_ARTIFACT = 64  # bytes before the header / after %%EOF worth extracting

ACTION_TYPES = {
    "GoTo", "GoToR", "GoToE", "GoToDp", "GoTo3DView", "Launch", "Thread", "URI", "Sound",
    "Movie", "Hide", "Named", "SubmitForm", "ResetForm", "ImportData", "JavaScript",
    "SetOCGState", "Rendition", "Trans", "RichMediaExecute",
}
AA_EVENTS = {
    "O": "page open", "C": "page close / calculate", "WC": "document will close",
    "WS": "document will save", "DS": "document did save", "WP": "document will print",
    "DP": "document did print", "E": "cursor enter", "X": "cursor exit", "D": "mouse down",
    "U": "mouse up", "Fo": "focus", "Bl": "blur", "PO": "page open", "PC": "page close",
    "PV": "page visible", "PI": "page invisible", "K": "keystroke", "F": "format",
    "V": "validate",
}
# Additional-action events that fire without the user touching the element.
AUTO_AA_EVENTS = {"O", "C", "WC", "WS", "DS", "WP", "DP", "PO", "PC", "PV", "PI"}
XFA_AUTO_ACTIVITIES = {"initialize", "docReady", "ready", "layoutReady", "docClose", "calculate"}
EXEC_EXTENSIONS = {
    "exe", "dll", "scr", "com", "pif", "cpl", "msi", "msp", "bat", "cmd", "ps1", "psm1", "vbs",
    "vbe", "js", "jse", "wsf", "wsh", "hta", "jar", "lnk", "sys", "ocx", "elf", "so", "sh",
    "app", "dylib", "apk", "reg", "iso", "img", "vhd", "vhdx",
}
EXEC_MIMES = {
    "application/x-dosexec", "application/x-executable", "application/x-sharedlib",
    "application/x-pie-executable", "application/x-mach-binary", "application/x-msdownload",
    "application/vnd.microsoft.portable-executable", "application/x-msi",
    "application/java-archive", "application/x-ms-shortcut",
}
URL_RE = re.compile(r"(?i)\b(?:https?|ftp)://[^\s'\"<>()\\`{}|^]+")
XMLNS_RE = re.compile(r"""(?:xmlns(?::[\w.-]+)?|xsi:schemaLocation)\s*=\s*(?:"[^"]*"|'[^']*')""")
# Keys that only make an object reachable; resolution continues upwards.
STRUCTURAL_KEYS = {"/Names", "/Kids", "/Annots", "/Fields", "/Root", "/Pages", "/Parent", "/P"}
XMP_PREFIXES = {
    "http://purl.org/dc/elements/1.1/": "dc",
    "http://ns.adobe.com/xap/1.0/": "xmp",
    "http://ns.adobe.com/pdf/1.3/": "pdf",
    "http://ns.adobe.com/xap/1.0/mm/": "xmpMM",
    "http://ns.adobe.com/xap/1.0/rights/": "xmpRights",
    "http://ns.adobe.com/photoshop/1.0/": "photoshop",
    "http://www.aiim.org/pdfa/ns/id/": "pdfaid",
    "http://www.npes.org/pdfx/ns/id/": "pdfxid",
    "http://ns.adobe.com/pdfx/1.3/": "pdfx",
    "http://ns.adobe.com/xap/1.0/sType/ResourceRef#": "stRef",
}


class Report:
    def __init__(self, sample, artifacts):
        self.sample = sample
        self.artifacts = artifacts
        self.warnings = []
        self.errors = []
        self.written = set()

    def _strip(self, msg):
        # qpdf prefixes messages with the in-container sample path.
        return msg.replace(self.sample + ": ", "").replace(self.sample + " (", "(")

    def warn(self, msg):
        msg = self._strip(msg)
        if msg not in self.warnings:
            self.warnings.append(msg)

    def error(self, msg):
        self.errors.append(self._strip(msg))

    def write_artifact(self, name, data):
        """Write `data` as artifacts/<name> (name made unique); returns the file name."""
        base, ext = os.path.splitext(name)
        candidate, n = name, 2
        while candidate in self.written:
            candidate = f"{base}-{n}{ext}"
            n += 1
        self.written.add(candidate)
        try:
            with open(os.path.join(self.artifacts, candidate), "wb") as f:
                f.write(data)
        except OSError as e:
            self.warn(f"cannot write artifact {candidate}: {e}")
            return None
        return candidate


def sanitize(name, fallback="file"):
    name = name.replace("\\", "/").rsplit("/", 1)[-1]
    name = re.sub(r"[^A-Za-z0-9._-]", "_", name).lstrip(".")
    return name[:100] or fallback


def hashes(data):
    return {
        "md5": hashlib.md5(data).hexdigest(),
        "sha1": hashlib.sha1(data).hexdigest(),
        "sha256": hashlib.sha256(data).hexdigest(),
    }


def excerpt(data, offset, total_size):
    """The first 256 bytes of data[offset:offset + total_size] as a JSON byte excerpt."""
    chunk = data[offset:offset + min(total_size, 256)]
    return {"offset": offset, "size": len(chunk), "total_size": total_size,
            "bytes_b64": base64.b64encode(chunk).decode("ascii")}


def ref(objgen):
    return f"{objgen[0]} {objgen[1]} R" if isinstance(objgen, tuple) else str(objgen)


def is_indirect(o):
    return getattr(o, "is_indirect", False)


def text(o):
    """Python text of a PDF string/name/number, or None."""
    if o is None:
        return None
    if isinstance(o, String):
        try:
            return str(o)
        except Exception:  # noqa: BLE001 - undecodable string: show bytes
            return bytes(o).decode("latin-1")
    if isinstance(o, Name):
        return str(o)
    if isinstance(o, pikepdf.Boolean):
        return "true" if bool(o) else "false"
    if isinstance(o, (pikepdf.Integer, pikepdf.Real)):
        return str(o)
    if isinstance(o, (Array, Dictionary, Stream)):
        return unparse(o)
    return str(o)


def unparse(o, limit=MAX_VALUE_CHARS):
    try:
        s = bytes(o.unparse()).decode("latin-1")
    except Exception:  # noqa: BLE001 - display only
        s = repr(o)
    return s if len(s) <= limit else s[:limit] + "…"


def name_of(o):
    return str(o)[1:] if isinstance(o, Name) else None


def get(d, key):
    try:
        return d.get(key)
    except Exception:  # noqa: BLE001 - malformed dictionary entry
        return None


def num(o):
    try:
        return int(o)
    except Exception:  # noqa: BLE001
        return None


def url_host(url):
    try:
        host = urllib.parse.urlsplit(url).hostname
    except ValueError:
        return None, None
    if not host:
        return None, None
    try:
        ip = ipaddress.ip_address(host)
        return host, "ipv6" if ip.version == 6 else "ipv4"
    except ValueError:
        return host, "domain"


# --------------------------------------------------------------------- pdfid


def _entropy_calc(self):
    """pdfid's cEntropy.calc with its Python 3 bug fixed: the non-stream
    bucket is a `map` iterator that the byte count exhausts, so the entropy
    outside streams always came out as 0.0."""
    non_stream = [a - s for a, s in zip(self.allBucket, self.streamBucket, strict=True)]
    self.nonStreamBucket = non_stream
    total, in_stream, outside = sum(self.allBucket), sum(self.streamBucket), sum(non_stream)
    ent = pdfid_mod.fEntropy
    return (
        total, sum(ent(x, total) for x in self.allBucket) if total else 0.0,
        in_stream, sum(ent(x, in_stream) for x in self.streamBucket) if in_stream else None,
        outside, sum(ent(x, outside) for x in non_stream) if outside else 0.0,
    )


pdfid_mod.cEntropy.calc = _entropy_calc


def run_pdfid(rep, data):
    out = {"version": pdfid_mod.__version__}
    try:
        doc = pdfid_mod.PDFiD(rep.sample, allNames=True, extraData=True, force=True, filebuffer=data)
    except Exception as e:  # noqa: BLE001 - pdfid failure must not stop the walk
        rep.error(f"pdfid: {e}")
        return out
    root = doc.documentElement
    att = root.getAttribute
    if att("ErrorOccured") == "True":
        rep.error("pdfid: " + att("ErrorMessage").strip().splitlines()[-1])
    out["is_pdf"] = att("IsPDF") == "True"
    out["header"] = att("Header")
    standard = []
    other = []
    names_seen = False
    for node in root.getElementsByTagName("Keyword"):
        entry = {
            "name": node.getAttribute("Name"),
            "count": int(node.getAttribute("Count")),
            "hexcode_count": int(node.getAttribute("HexcodeCount")),
        }
        (other if names_seen else standard).append(entry)
        # pdfid lists its keywords, then "/Colors > 2^24", then every other name.
        if entry["name"] == "/Colors > 2^24":
            names_seen = True
    out["keywords"] = standard
    # allNames also counts "names" inside binary stream data, so only the
    # hex-encoded ones (an obfuscation signal) are listed.
    out["names"] = [n for n in other if n["hexcode_count"]]
    out["names_total"] = len(other)

    def number(attr, conv):
        v = att(attr).strip()
        try:
            return round(conv(v), 4) if conv is float else conv(v)
        except ValueError:
            return None

    out["eof_count"] = number("CountEOF", int)
    out["bytes_after_last_eof"] = number("CountCharsAfterLastEOF", int)
    out["entropy"] = {
        "total": number("TotalEntropy", float),
        "total_bytes": number("TotalCount", int),
        "inside_streams": number("StreamEntropy", float),
        "inside_streams_bytes": number("StreamCount", int),
        "outside_streams": number("NonStreamEntropy", float),
        "outside_streams_bytes": number("NonStreamCount", int),
    }
    out["dates"] = [
        {"name": n.getAttribute("Name"), "value": n.getAttribute("Value")}
        for n in root.getElementsByTagName("Date")
    ]
    return out


# --------------------------------------------------------------------- walk


class Walker:
    """Walks every indirect object once, recording references and the
    dictionaries that matter (actions, scripts, file specifications)."""

    def __init__(self, rep, pdf):
        self.rep = rep
        self.pdf = pdf
        self.refs = defaultdict(list)  # objgen -> [(owner objgen | "trailer", path)]
        self.found = []  # (owner, path, dict)
        self.objects = {}  # objgen -> object
        self.streams = []  # indirect streams
        self.page_of = {}  # page objgen -> page number (1-based)
        self.annot_page = {}  # annotation objgen -> page number
        self.direct_objects = 0

    def run(self):
        for i, page in enumerate(self.pdf.pages, 1):
            obj = page.obj
            self.page_of[obj.objgen] = i
            annots = get(obj, "/Annots")
            if isinstance(annots, Array):
                for a in annots:
                    if is_indirect(a):
                        self.annot_page.setdefault(a.objgen, i)
        for o in self.pdf.objects:
            if o is None or not is_indirect(o):
                continue
            og = o.objgen
            self.objects[og] = o
            if isinstance(o, Stream):
                self.streams.append(o)
                self.walk(o.stream_dict, og, (), 0, o)
            else:
                self.walk(o, og, (), 0)
        self.walk(self.pdf.trailer, "trailer", (), 0)

    def walk(self, val, owner, path, depth, stream=None):
        if depth > WALK_DEPTH:
            self.rep.warn(f"object {ref(owner)}: nesting deeper than {WALK_DEPTH} not walked")
            return
        if isinstance(val, Dictionary):
            try:
                keys = set(val.keys())
            except Exception:  # noqa: BLE001
                return
            if keys & {"/S", "/JS", "/EF"} or name_of(get(val, "/Subtype")) == "RichMedia":
                self.found.append((owner, path, stream if stream is not None else val))
            items = val.items()
        elif isinstance(val, Array):
            items = enumerate(val)
        else:
            return
        for k, v in items:
            if is_indirect(v):
                self.refs[v.objgen].append((owner, path + (k,)))
            elif isinstance(v, (Dictionary, Array)):
                self.walk(v, owner, path + (k,), depth + 1)

    # -- context resolution

    def obj(self, owner):
        return self.pdf.trailer if owner == "trailer" else self.objects.get(owner)

    def at(self, owner, path):
        cur = self.obj(owner)
        for k in path:
            if cur is None:
                return None
            try:
                cur = cur[k]
            except Exception:  # noqa: BLE001
                return None
        return cur

    def host(self, owner, path):
        """Human description of the object holding `path`."""
        if owner == "trailer":
            return "trailer"
        o = self.obj(owner)
        if isinstance(o, Stream):
            o = o.stream_dict
        if not isinstance(o, Dictionary):
            return f"object {ref(owner)}"
        # A direct annotation inside a page's /Annots array.
        if path and path[0] == "/Annots" and owner in self.page_of and len(path) > 1:
            inner = self.at(owner, path[:2])
            sub = name_of(get(inner, "/Subtype")) if isinstance(inner, Dictionary) else None
            return f"{sub or 'annotation'} annotation (direct) on page {self.page_of[owner]}"
        typ = name_of(get(o, "/Type"))
        sub = name_of(get(o, "/Subtype"))
        if typ == "Catalog":
            return "document catalog"
        if owner in self.page_of:
            return f"page {self.page_of[owner]}"
        if typ == "Annot" or owner in self.annot_page or (sub and get(o, "/Rect") is not None):
            page = self.annot_page.get(owner)
            if page is None:
                p = get(o, "/P")
                page = self.page_of.get(p.objgen) if is_indirect(p) else None
            label = f"{sub or 'annotation'} annotation {ref(owner)}"
            if sub == "Widget" or get(o, "/FT") is not None:
                t = text(get(o, "/T"))
                if t:
                    label += f" (field '{t}')"
            return label + (f" on page {page}" if page else "")
        if get(o, "/FT") is not None or (get(o, "/T") is not None and get(o, "/Kids") is not None):
            return f"form field '{text(get(o, '/T'))}' {ref(owner)}"
        if get(o, "/Title") is not None and (get(o, "/Parent") is not None or get(o, "/Dest") is not None):
            return f"outline item '{text(get(o, '/Title'))}'"
        return f"{typ or 'object'} {ref(owner)}"

    @staticmethod
    def classify(path):
        keys = [k for k in path if isinstance(k, str)]
        for i in range(len(keys) - 1, -1, -1):
            k = keys[i]
            if k == "/OpenAction":
                return "OpenAction"
            if k == "/AA":
                ev = keys[i + 1][1:] if i + 1 < len(keys) else "?"
                return f"AA/{ev}"
            if k == "/JavaScript":
                return "Names/JavaScript"
            if k == "/EmbeddedFiles":
                return "Names/EmbeddedFiles"
            if k == "/A":
                return "A"
        return None

    def resolve(self, owner, path, seen=None, depth=0):
        """Triggers of the dictionary at owner/path: [(trigger, host)]."""
        seen = set() if seen is None else seen
        if depth > RESOLVE_DEPTH:
            return []
        keys = [k for k in path if isinstance(k, str)]
        if "/Next" in keys:
            idx = max(i for i, k in enumerate(path) if k == "/Next")
            return [(t + " → Next", h) for t, h in self.resolve(owner, path[:idx], seen, depth + 1)]
        trig = self.classify(path)
        if trig:
            return [(trig, self.host(owner, path))]
        if owner == "trailer":
            return []
        meaningful = [k for k in keys if k not in STRUCTURAL_KEYS]
        if meaningful:
            # Some other key of an object, e.g. the catalog's /AF array.
            return [("/".join(k.lstrip("/") for k in meaningful), self.host(owner, path))]
        # Name-tree entry name: ("/Names", i) inside a tree node.
        label = None
        if len(path) == 2 and path[0] == "/Names" and isinstance(path[1], int) and path[1] > 0:
            label = text(self.at(owner, ("/Names", path[1] - 1)))
        out = []
        referrers = self.refs.get(owner, [])
        for src, spath in referrers:
            if (src, spath) in seen:
                continue
            seen.add((src, spath))
            for t, h in self.resolve(src, spath, seen, depth + 1):
                out.append((t + (f" '{label}'" if label else ""), h))
        if not out and depth == 0 and not referrers:
            out.append(("unreferenced", f"object {ref(owner)}"))
        return out


def trigger_auto(trigger):
    t = trigger.split(" → ")[0].split(" '")[0]
    if t in ("OpenAction", "Names/JavaScript"):
        return True
    return t.startswith("AA/") and t[3:] in AUTO_AA_EVENTS


def location(owner, path):
    p = "".join(f"[{k}]" if isinstance(k, int) else k for k in path)
    return ref(owner) + (f" {p}" if p else "")


def filespec_name(fs):
    if fs is None:
        return None
    if isinstance(fs, String):
        return text(fs)
    if isinstance(fs, Dictionary):
        for key in ("/UF", "/F", "/Unix", "/DOS", "/Mac"):
            v = get(fs, key)
            if isinstance(v, String):
                return text(v)
    return text(fs)


# --------------------------------------------------------------------- analysis


def stream_data(rep, s, what):
    try:
        return s.read_bytes(), True
    except Exception as e:  # noqa: BLE001 - undecodable stream: keep raw bytes
        rep.warn(f"{what} {ref(s.objgen)}: cannot decode stream ({e}); using raw bytes")
        try:
            return s.read_raw_bytes(), False
        except Exception as e2:  # noqa: BLE001
            rep.warn(f"{what} {ref(s.objgen)}: cannot read stream ({e2})")
            return b"", False


def code_text(data):
    if data.startswith(b"\xfe\xff"):
        return data[2:].decode("utf-16-be", "replace")
    if data.startswith(b"\xef\xbb\xbf"):
        return data[3:].decode("utf-8", "replace")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("latin-1")


def urls_in(s):
    return sorted({u.rstrip(".,;:!?") for u in URL_RE.findall(s)})


class Analysis:
    def __init__(self, rep, pdf):
        self.rep = rep
        self.pdf = pdf
        self.w = Walker(rep, pdf)
        self.javascript = []
        self.actions = []
        self.uris = []
        self.embedded = []
        self.code_budget = MAX_CODE_TOTAL

    def run(self):
        self.w.run()
        out = {"structure": self.structure()}
        self.scan_found()
        out["javascript"] = self.javascript
        out["actions"] = self.actions
        out["embedded_files"] = self.embedded_files()
        out["forms"] = self.forms()
        out["metadata"] = self.metadata()
        out["uris"] = self.uris
        return out

    # -- structure

    def structure(self):
        pdf, w = self.pdf, self.w
        filters = Counter()
        types = Counter()
        annot_types = Counter()
        jbig2 = []
        chains = 0
        obj_streams = 0
        obj_stream_objects = 0
        xref_streams = 0
        images = 0
        for s in w.streams:
            d = s.stream_dict
            f = get(d, "/Filter")
            names = [str(x) for x in f] if isinstance(f, Array) else ([str(f)] if f is not None else [])
            for n in names:
                filters[n] += 1
            if len(names) > 1:
                chains += 1
            if "/JBIG2Decode" in names:
                jbig2.append(ref(s.objgen))
            t = name_of(get(d, "/Type"))
            if t == "ObjStm":
                obj_streams += 1
                obj_stream_objects += num(get(d, "/N")) or 0
            elif t == "XRef":
                xref_streams += 1
            if name_of(get(d, "/Subtype")) == "Image":
                images += 1
        fonts = 0
        for o in w.objects.values():
            if isinstance(o, Dictionary):
                t = name_of(get(o, "/Type"))
                if t:
                    types[t] += 1
                if t == "Font":
                    fonts += 1
        for og in w.annot_page:
            a = w.objects.get(og)
            if isinstance(a, Dictionary):
                annot_types[name_of(get(a, "/Subtype")) or "?"] += 1
        xref = Counter()
        try:
            for entry in pdf.get_xref_table().values():
                xref[{0: "free", 1: "uncompressed", 2: "compressed"}.get(entry.type, str(entry.type))] += 1
        except Exception as e:  # noqa: BLE001
            self.rep.warn(f"cannot read xref table: {e}")
        outlines = 0
        try:
            with pdf.open_outline() as ol:
                stack = list(ol.root)
                while stack and outlines < 100000:
                    item = stack.pop()
                    outlines += 1
                    stack.extend(item.children)
        except Exception as e:  # noqa: BLE001
            self.rep.warn(f"cannot read outlines: {e}")
        return {
            "pdf_version": pdf.pdf_version,
            "extension_level": pdf.extension_level,
            "pages": len(pdf.pages),
            "objects": len(w.objects),
            "streams": len(w.streams),
            "object_streams": obj_streams,
            "objects_in_object_streams": obj_stream_objects,
            "xref_streams": xref_streams,
            "xref_entries": dict(xref),
            "images": images,
            "fonts": fonts,
            "annotations": dict(sorted(annot_types.items())),
            "outline_items": outlines,
            "object_types": dict(sorted(types.items())),
            "filters": dict(filters.most_common()),
            "filter_chains": chains,
            "jbig2_streams": jbig2,
            "linearized": pdf.is_linearized,
            "trailer_keys": sorted(pdf.trailer.keys()),
            "has_id": get(pdf.trailer, "/ID") is not None,
        }

    # -- actions and scripts

    def triggers(self, owner, path):
        res = self.w.resolve(owner, path)
        seen, out = set(), []
        for t, h in res:
            if (t, h) not in seen:
                seen.add((t, h))
                out.append({"trigger": t, "host": h, "auto": trigger_auto(t)})
        return out

    def add_uri(self, uri, source, obj, trig=None):
        if not uri or len(self.uris) >= MAX_URIS:
            return
        uri = uri.strip()
        for u in self.uris:
            if u["uri"] == uri and u["source"] == source and u["object"] == obj:
                return
        host, kind = url_host(uri)
        self.uris.append({
            "uri": uri, "source": source, "object": obj, "trigger": trig,
            "host": host, "host_type": kind,
        })

    def scan_found(self):
        for owner, path, d in self.w.found:
            dd = d.stream_dict if isinstance(d, Stream) else d
            if get(dd, "/JS") is not None:
                self.add_js(owner, path, dd)
            s = name_of(get(dd, "/S"))
            if s in ACTION_TYPES:
                self.add_action(owner, path, dd, s)
            elif name_of(get(dd, "/Subtype")) == "RichMedia":
                self.add_action(owner, path, dd, "RichMedia")

    def add_js(self, owner, path, d):
        js = get(d, "/JS")
        js_obj = None
        if isinstance(js, Stream):
            js_obj = ref(js.objgen)
            data, _ = stream_data(self.rep, js, "JavaScript")
        elif isinstance(js, String):
            data = bytes(js)
        else:
            self.rep.warn(f"{location(owner, path)}: /JS is neither string nor stream")
            return
        code = code_text(data)
        trig = self.triggers(owner, path)
        self.record_js(code, location(owner, path), trig, js_obj,
                       f"js-{owner[0] if isinstance(owner, tuple) else owner}.js")

    def record_js(self, code, where, trig, js_obj, artifact_name):
        raw = code.encode("utf-8", "surrogatepass")
        art = self.rep.write_artifact(artifact_name, raw)
        shown = code
        truncated = False
        limit = min(MAX_CODE_CHARS, self.code_budget)
        if len(shown) > limit:
            shown, truncated = shown[:limit], True
        self.code_budget -= len(shown)
        entry = {
            "id": len(self.javascript) + 1,
            "object": where,
            "js_stream": js_obj,
            "triggers": trig,
            "auto": any(t["auto"] for t in trig),
            "length": len(code),
            "sha256": hashlib.sha256(raw).hexdigest(),
            "artifact": art,
            "urls": urls_in(code),
            "code": shown,
            "truncated": truncated,
        }
        self.javascript.append(entry)
        for u in entry["urls"]:
            self.add_uri(u, "JavaScript", where, f"script {entry['id']}")

    def add_action(self, owner, path, d, s):
        if len(self.actions) >= MAX_ACTIONS:
            if len(self.actions) == MAX_ACTIONS:
                self.rep.warn(f"more than {MAX_ACTIONS} actions; the rest are not listed")
                self.actions.append(None)
            return
        where = location(owner, path)
        trig = self.triggers(owner, path)
        a = {"type": s, "object": where, "triggers": trig, "auto": any(t["auto"] for t in trig)}
        tlabel = trig[0]["trigger"] if trig else None
        if s == "URI":
            a["uri"] = text(get(d, "/URI"))
            a["target"] = a["uri"]
            self.add_uri(a["uri"], "URI action", where, tlabel)
        elif s == "Launch":
            platforms = {}
            for key in ("/Win", "/Unix", "/Mac"):
                p = get(d, key)
                if isinstance(p, Dictionary):
                    platforms[key[1:]] = {
                        k[1:]: text(get(p, k)) for k in ("/F", "/D", "/O", "/P") if get(p, k) is not None
                    }
                elif p is not None:
                    platforms[key[1:]] = {"F": text(p)}
            file = filespec_name(get(d, "/F"))
            win = platforms.get("Win", {})
            a["file"] = file or win.get("F") or next((p.get("F") for p in platforms.values() if p.get("F")), None)
            a["params"] = win.get("P")
            a["directory"] = win.get("D")
            a["operation"] = win.get("O")
            a["platforms"] = platforms
            nw = get(d, "/NewWindow")
            a["new_window"] = bool(nw) if nw is not None else None
            a["target"] = " ".join(x for x in (a["file"], a["params"]) if x)
            if a["file"] and URL_RE.match(a["file"]):
                self.add_uri(a["file"], "Launch action", where, tlabel)
        elif s in ("GoToR", "GoToE", "ImportData", "SubmitForm"):
            fs = get(d, "/F")
            a["file"] = filespec_name(fs)
            if isinstance(fs, Dictionary) and name_of(get(fs, "/FS")) == "URL":
                a["url"] = a["file"]
            if s in ("GoToR", "GoToE"):
                dest = get(d, "/D")
                if dest is not None:
                    a["destination"] = text(dest)
                nw = get(d, "/NewWindow")
                if nw is not None:
                    a["new_window"] = bool(nw)
            if s == "GoToE" and get(d, "/T") is not None:
                a["embedded_target"] = unparse(get(d, "/T"))
            if s == "SubmitForm":
                a["flags"] = num(get(d, "/Flags"))
                if get(d, "/Fields") is not None:
                    a["fields"] = unparse(get(d, "/Fields"))
            a["target"] = a["file"]
            if a["file"] and URL_RE.match(a["file"]):
                self.add_uri(a["file"], f"{s} action", where, tlabel)
        elif s == "JavaScript":
            js = get(d, "/JS")
            a["target"] = f"JavaScript ({ref(js.objgen)})" if isinstance(js, Stream) else "JavaScript (string)"
        elif s == "Named":
            a["target"] = text(get(d, "/N"))
        elif s == "GoTo":
            a["target"] = text(get(d, "/D"))
        elif s in ("Hide", "ResetForm"):
            a["target"] = text(get(d, "/T") if s == "Hide" else get(d, "/Fields"))
        elif s == "RichMedia":
            assets = []
            content = get(d, "/RichMediaContent")
            tree = get(content, "/Assets") if isinstance(content, Dictionary) else None
            names = get(tree, "/Names") if isinstance(tree, Dictionary) else None
            if isinstance(names, Array):
                assets = [text(x) for i, x in enumerate(names) if i % 2 == 0]
            a["assets"] = assets
            a["target"] = ", ".join(a for a in assets if a) or None
        else:
            a["target"] = unparse(d, 200)
        self.actions.append(a)

    # -- embedded files

    def embedded_files(self):
        specs = {}  # stream objgen -> spec info
        for owner, path, d in self.w.found:
            if isinstance(d, Stream):
                continue
            ef = get(d, "/EF")
            if not isinstance(ef, Dictionary):
                continue
            name = filespec_name(d)
            for key in ("/UF", "/F", "/DOS", "/Mac", "/Unix"):
                s = get(ef, key)
                if isinstance(s, Stream) and s.objgen not in specs:
                    specs[s.objgen] = {
                        "name": name,
                        "description": text(get(d, "/Desc")),
                        "relationship": name_of(get(d, "/AFRelationship")),
                        "filespec": location(owner, path),
                        "triggers": self.triggers(owner, path),
                    }
        out = []
        for s in self.w.streams:
            dd = s.stream_dict
            og = s.objgen
            if og not in specs and name_of(get(dd, "/Type")) != "EmbeddedFile":
                continue
            info = specs.get(og, {"name": None, "description": None, "relationship": None,
                                  "filespec": None, "triggers": []})
            data, decoded = stream_data(self.rep, s, "embedded file")
            params = get(dd, "/Params")
            declared = num(get(params, "/Size")) if isinstance(params, Dictionary) else None
            sub = get(dd, "/Subtype")
            try:
                mime = magic.from_buffer(data, mime=True)
                desc = magic.from_buffer(data)
            except Exception as e:  # noqa: BLE001
                mime = desc = None
                self.rep.warn(f"embedded file {ref(og)}: libmagic failed ({e})")
            name = info["name"]
            ext = name.rsplit(".", 1)[-1].lower() if name and "." in name else ""
            reason = None
            if data[:2] == b"MZ":
                reason = "MZ header"
            elif data[:4] == b"\x7fELF":
                reason = "ELF header"
            elif data[:4] in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe"):
                reason = "Mach-O header"
            elif mime in EXEC_MIMES:
                reason = f"type {mime}"
            elif ext in EXEC_EXTENSIONS:
                reason = f"extension .{ext}"
            art = self.rep.write_artifact(f"embedded-{og[0]}-{sanitize(name or 'unnamed')}", data)
            out.append({
                "object": ref(og),
                **info,
                "declared_mime": str(sub)[1:] if isinstance(sub, Name) else text(sub),
                "declared_size": declared,
                "size": len(data),
                "decoded": decoded,
                **hashes(data),
                "mime": mime,
                "magic": desc,
                "executable": reason is not None,
                "executable_reason": reason,
                "artifact": art,
                "created": text(get(params, "/CreationDate")) if isinstance(params, Dictionary) else None,
                "modified": text(get(params, "/ModDate")) if isinstance(params, Dictionary) else None,
            })
        self.embedded = out
        return out

    # -- forms

    def forms(self):
        af = get(self.pdf.Root, "/AcroForm")
        if not isinstance(af, Dictionary):
            return {"acroform": False, "fields": [], "xfa": []}
        fields = []
        stack = []
        top = get(af, "/Fields")
        if isinstance(top, Array):
            stack = [(f, "", None, 0) for f in reversed(list(top))]
        visited = set()
        while stack and len(fields) < MAX_FIELDS:
            f, parent, ft, depth = stack.pop()
            if not isinstance(f, Dictionary) or depth > 32:
                continue
            if is_indirect(f):
                if f.objgen in visited:
                    continue
                visited.add(f.objgen)
            t = text(get(f, "/T"))
            full = ".".join(x for x in (parent, t) if x)
            ft = name_of(get(f, "/FT")) or ft
            kids = get(f, "/Kids")
            has_field_kids = isinstance(kids, Array) and any(
                isinstance(k, Dictionary) and get(k, "/T") is not None for k in kids
            )
            if t is not None and not has_field_kids:
                v = get(f, "/V")
                fields.append({
                    "name": full,
                    "type": ft,
                    "value": text(v) if v is not None else None,
                    "flags": num(get(f, "/Ff")),
                    "object": ref(f.objgen) if is_indirect(f) else None,
                    "actions": [k[1:] for k in ("/A", "/AA") if get(f, k) is not None],
                })
            if isinstance(kids, Array):
                stack.extend((k, full, ft, depth + 1) for k in reversed(list(kids)))
        if stack:
            self.rep.warn(f"more than {MAX_FIELDS} form fields; the rest are not listed")
        out = {
            "acroform": True,
            "fields": fields,
            "need_appearances": bool(get(af, "/NeedAppearances")) if get(af, "/NeedAppearances") is not None else None,
            "sig_flags": num(get(af, "/SigFlags")),
            "xfa": [],
            "xfa_scripts": [],
        }
        xfa = get(af, "/XFA")
        parts = []
        if isinstance(xfa, Stream):
            parts = [("xdp", xfa)]
        elif isinstance(xfa, Array):
            items = list(xfa)
            for i in range(0, len(items) - 1, 2):
                if isinstance(items[i + 1], Stream):
                    parts.append((text(items[i]) or f"part{i // 2}", items[i + 1]))
        blobs = []
        for pname, s in parts:
            data, _ = stream_data(self.rep, s, "XFA")
            blobs.append(data)
            out["xfa"].append({"part": pname, "object": ref(s.objgen), "size": len(data), **hashes(data)})
        if blobs:
            whole = b"".join(blobs)
            out["xfa_artifact"] = self.rep.write_artifact("xfa.xml", whole)
            out["xfa_size"] = len(whole)
            self.xfa_scripts(code_text(whole), out)
        return out

    def xfa_scripts(self, xml, out):
        for k, m in enumerate(re.finditer(r"(?is)<script\b([^>]*)>(.*?)</script\s*>", xml), 1):
            attrs, body = m.group(1), html.unescape(m.group(2))
            ct = re.search(r"""contentType\s*=\s*["']([^"']*)""", attrs)
            ctype = ct.group(1) if ct else "application/x-formcalc"
            before = xml[: m.start()]
            ev = before.rfind("<event")
            activity = None
            if ev >= 0 and before.rfind("</event", ev) < 0:
                am = re.search(r"""activity\s*=\s*["']([^"']*)""", xml[ev: m.start()])
                activity = am.group(1) if am else None
            language = "javascript" if "javascript" in ctype.lower() else "formcalc"
            entry = {"index": k, "content_type": ctype, "language": language,
                     "activity": activity, "length": len(body)}
            out["xfa_scripts"].append(entry)
            if language == "javascript":
                trig = [{"trigger": f"XFA {activity or 'script'}", "host": "XFA form",
                         "auto": activity in XFA_AUTO_ACTIVITIES}]
                self.record_js(body, f"XFA script {k}", trig, None, f"js-xfa-{k}.js")
                entry["javascript_id"] = self.javascript[-1]["id"]
            else:
                for u in urls_in(body):
                    self.add_uri(u, "XFA", f"XFA script {k}")
        for u in urls_in(XMLNS_RE.sub("", xml)):
            self.add_uri(u, "XFA", "XFA form")

    # -- metadata

    def metadata(self):
        out = {"docinfo": {}, "xmp": {}}
        info = get(self.pdf.trailer, "/Info")
        if isinstance(info, Dictionary):
            for k, v in info.items():
                out["docinfo"][k[1:]] = text(v)
        try:
            meta = self.pdf.open_metadata(set_pikepdf_as_editor=False, update_docinfo=False, strict=False)
            for k, v in meta.items():
                m = re.match(r"\{(.*)\}(.*)", k)
                key = f"{XMP_PREFIXES.get(m.group(1), m.group(1))}:{m.group(2)}" if m else k
                if isinstance(v, (list, set, tuple)):
                    v = "; ".join(str(x) for x in v)
                out["xmp"][key] = str(v)
        except Exception as e:  # noqa: BLE001
            self.rep.warn(f"cannot parse XMP metadata: {e}")
        md = get(self.pdf.Root, "/Metadata")
        if isinstance(md, Stream):
            data, _ = stream_data(self.rep, md, "XMP")
            out["xmp_size"] = len(data)
        return out


# --------------------------------------------------------------------- encryption


def encryption_opened(pdf):
    e = pdf.encryption
    enc = pdf.trailer.get("/Encrypt")
    return {
        "encrypted": True,
        "filter": text(get(enc, "/Filter")) if isinstance(enc, Dictionary) else None,
        "R": e.R,
        "V": e.V,
        "P": e.P,
        "bits": e.bits,
        "stream_method": e.stream_method.name,
        "string_method": e.string_method.name,
        "file_method": e.file_method.name,
        "user_password_empty": pdf.user_password_matched,
        "owner_password_empty": pdf.owner_password_matched,
        "permissions": {k: bool(v) for k, v in pdf.allow._asdict().items()},
        "source": "pikepdf",
    }


def encryption_raw(data):
    """Best-effort /Encrypt fields straight from the bytes (password unknown)."""
    out = {"encrypted": True, "user_password_empty": False, "source": "raw"}
    body = None
    # The last /Encrypt reference belongs to the newest trailer.
    refs = list(re.finditer(rb"/Encrypt\s+(\d+)\s+(\d+)\s+R", data))
    m = refs[-1] if refs else None
    if m:
        om = re.search(rb"(?<!\d)" + m.group(1) + rb"\s+" + m.group(2) + rb"\s+obj(.{0,4096}?)endobj", data, re.S)
        body = om.group(1) if om else None
    else:
        dm = re.search(rb"/Encrypt\s*(<<.{0,4096})", data, re.S)
        body = dm.group(1) if dm else None
    if body:
        top = top_level_dict(body)
        for key, pat in (("R", rb"/R\s+(\d+)"), ("V", rb"/V\s+(\d+)"), ("P", rb"/P\s+(-?\d+)"),
                         ("bits", rb"/Length\s+(\d+)")):
            v = re.search(pat, top)
            if v:
                out[key] = int(v.group(1))
        f = re.search(rb"/Filter\s*/(\w+)", top)
        if f:
            out["filter"] = "/" + f.group(1).decode("latin-1")
        # The crypt filter method lives in the nested /CF dictionary.
        cfm = re.search(rb"/CFM\s*/(\w+)", body)
        if cfm:
            out["stream_method"] = cfm.group(1).decode("latin-1")
    return out


def top_level_dict(body):
    """The bytes at nesting depth 1 of the first dictionary in `body`, with
    strings and nested dictionaries/arrays removed."""
    out = bytearray()
    depth = 0
    i, n = 0, len(body)
    while i < n:
        c = body[i]
        if body.startswith(b"<<", i):
            depth += 1
            i += 2
            continue
        if body.startswith(b">>", i):
            depth -= 1
            i += 2
            if depth == 0:
                break
            continue
        if c == 0x28:  # literal string: skip, honouring nesting and escapes
            level = 0
            while i < n:
                ch = body[i]
                if ch == 0x5C:
                    i += 2
                    continue
                level += ch == 0x28
                level -= ch == 0x29
                i += 1
                if level == 0:
                    break
            out += b" "
            continue
        if c == 0x3C:  # hex string
            end = body.find(b">", i)
            i = n if end < 0 else end + 1
            out += b" "
            continue
        if c == 0x5B:
            depth += 1
        elif c == 0x5D:
            depth -= 1
        elif depth == 1:
            out.append(c)
        i += 1
    return bytes(out)


# --------------------------------------------------------------------- heuristics


def heuristics(doc):
    h = []

    def add(hid, severity, title, detail):
        h.append({"id": hid, "severity": severity, "title": title, "detail": detail})

    f = doc["file"]
    pid = doc.get("pdfid", {})
    js = doc.get("javascript", [])
    actions = [a for a in doc.get("actions", []) if a]
    emb = doc.get("embedded_files", [])
    st = doc.get("structure") or {}
    enc = doc.get("encryption") or {}
    kw = {k["name"]: k for k in pid.get("keywords", [])}

    auto_js = [j for j in js if j["auto"]]
    if auto_js:
        add("javascript_auto", "high", "JavaScript runs automatically",
            "; ".join(f"script {j['id']} via {', '.join(t['trigger'] for t in j['triggers'] if t['auto'])}"
                      for j in auto_js))
    if js:
        add("javascript", "medium", "JavaScript present", f"{len(js)} script(s)")
    elif (kw.get("/JS", {}).get("count") or kw.get("/JavaScript", {}).get("count")):
        # With the structure parsed and no script found, the keyword sits in
        # stream data (pdfid scans raw bytes) — a weak signal.
        add("javascript_keyword", "low" if st else "medium", "JavaScript keyword present",
            "pdfid counts /JS or /JavaScript but no script "
            + ("exists in the parsed objects" if st else "could be parsed"))
    launch = [a for a in actions if a["type"] == "Launch"]
    if launch:
        add("launch", "high", "Launch action",
            "; ".join(f"{a.get('target') or '?'} ({a['object']}; "
                      f"{', '.join(t['trigger'] for t in a['triggers']) or 'no trigger'})" for a in launch))
    elif kw.get("/Launch", {}).get("count"):
        if st:
            add("launch_keyword", "low", "Launch keyword present",
                "pdfid counts /Launch but no Launch action exists in the parsed objects")
        else:
            add("launch", "high", "Launch action", "pdfid counts /Launch (structure not parsed)")
    exe = [e for e in emb if e["executable"]]
    if exe:
        add("embedded_executable", "high", "Embedded executable",
            "; ".join(f"{e['name'] or e['object']} ({e['executable_reason']})" for e in exe))
    if emb:
        add("embedded_file", "low", "Embedded files", f"{len(emb)} file(s)")
    auto_other = [a for a in actions
                  if a["auto"] and a["type"] not in ("JavaScript", "Launch", "GoTo", "Named")]
    if auto_other:
        add("auto_action", "medium", "Automatic action",
            "; ".join(f"{a['type']} {a.get('target') or ''}".strip() for a in auto_other))
    remote = [a for a in actions if a["type"] in ("GoToR", "GoToE", "ImportData", "SubmitForm")]
    if remote:
        add("remote_action", "medium", "Actions reaching other files or servers",
            "; ".join(f"{a['type']} {a.get('target') or ''}".strip() for a in remote))
    if [a for a in actions if a["type"] == "RichMedia"] or kw.get("/RichMedia", {}).get("count"):
        add("richmedia", "medium", "RichMedia (Flash) content", "RichMedia annotation or keyword present")
    jb = len(st.get("jbig2_streams", [])) or kw.get("/JBIG2Decode", {}).get("count", 0)
    if jb:
        add("jbig2", "medium", "JBIG2Decode filter", f"{jb} stream(s); JBIG2 decoders were exploited repeatedly")
    if kw.get("/Colors > 2^24", {}).get("count"):
        add("colors_overflow", "high", "/Colors > 2^24 (CVE-2009-3459)", "integer overflow pattern")
    obf = [k for k in pid.get("keywords", []) if k["hexcode_count"] and k["name"] != "/Colors > 2^24"]
    # Hex escapes of plain letters/digits are obfuscation; escapes of
    # characters that need them (e.g. "/" in MIME subtype names) are not.
    obf_names = [k for k in pid.get("names", []) if k["hexcode_count"] and k["name"][1:].isalnum()]
    if obf:
        add("obfuscated_names", "high", "Hex-obfuscated keywords",
            ", ".join(f"{k['name']} ({k['hexcode_count']}x)" for k in obf))
    elif obf_names:
        add("obfuscated_names", "low", "Hex-encoded names",
            ", ".join(f"{k['name']} ({k['hexcode_count']}x)" for k in obf_names[:20]))
    after = pid.get("bytes_after_last_eof")
    if after:
        add("data_after_eof", "medium" if after > 1024 else "low", "Data after last %%EOF", f"{after} bytes")
    if pid.get("eof_count") == 0:
        add("no_eof", "low", "No %%EOF marker", "file may be truncated or not a PDF")
    off = f.get("header_offset")
    if off is None:
        add("no_header", "high", "No %PDF header", "readers may still render it")
    elif off > 1024:
        add("header_offset", "high", "%PDF header beyond the first 1024 bytes", f"offset {off}")
    elif off > 0:
        add("header_offset", "medium", "%PDF header not at offset 0", f"offset {off}")
    if enc.get("encrypted"):
        if enc.get("user_password_empty"):
            add("encrypted", "low", "Encrypted (empty user password)",
                f"R{enc.get('R')} {enc.get('stream_method') or ''}".strip())
        else:
            add("encrypted", "medium", "Encrypted with a user password",
                "content could not be decrypted; structural analysis skipped")
    if doc.get("forms", {}).get("xfa"):
        add("xfa", "low", "XFA form", f"{len(doc['forms']['xfa'])} part(s)")
    if st.get("filter_chains"):
        add("filter_chains", "low", "Chained stream filters", f"{st['filter_chains']} stream(s)")
    order = {"high": 0, "medium": 1, "low": 2}
    h.sort(key=lambda x: order[x["severity"]])
    return h


# --------------------------------------------------------------------- main


def main():
    if len(sys.argv) != 3:
        print("usage: pdf-report <sample.pdf> <artifacts-dir>", file=sys.stderr)
        return 2
    sample, artifacts = sys.argv[1], sys.argv[2]
    try:
        with open(sample, "rb") as fh:
            data = fh.read()
        os.makedirs(artifacts, exist_ok=True)
    except OSError as e:
        print(f"pdf-report: {e}", file=sys.stderr)
        return 1
    rep = Report(sample, artifacts)
    header_at = data.find(b"%PDF-")
    header = None
    if header_at >= 0:
        hm = re.match(rb"%PDF-[0-9.]{1,8}", data[header_at:header_at + 16])
        header = hm.group(0).decode() if hm else None
    doc = {
        "tools": {
            "pdfid": pdfid_mod.__version__,
            "pdfid_package": importlib.metadata.version("pdfid"),
            "pikepdf": pikepdf.__version__,
            "qpdf": pikepdf.__libqpdf_version__,
        },
        "file": {
            "name": os.path.basename(sample),
            "size": len(data),
            **hashes(data),
            "header": header,
            "header_offset": header_at if header_at >= 0 else None,
        },
    }
    if header_at > 0:
        doc["file"]["before_header_bytes"] = excerpt(data, 0, header_at)
        if header_at >= MIN_SLACK_ARTIFACT:
            doc["file"]["before_header_artifact"] = rep.write_artifact("before-header.bin", data[:header_at])
    eof = data.rfind(b"%%EOF")
    if eof >= 0:
        tail = data[eof + 5:].lstrip(b"\r\n")
        if tail:
            doc["file"]["after_eof_bytes"] = excerpt(data, len(data) - len(tail), len(tail))
        if len(tail.strip()) >= MIN_SLACK_ARTIFACT:
            doc["file"]["after_eof_artifact"] = rep.write_artifact("after-eof.bin", tail)
    doc["pdfid"] = run_pdfid(rep, data)

    pdf = None
    try:
        pdf = pikepdf.open(sample, conversion_mode="explicit")
    except pikepdf.PasswordError:
        doc["encryption"] = encryption_raw(data)
        rep.error("pikepdf: a user password is required; structural analysis skipped")
    except Exception as e:  # noqa: BLE001 - unparseable: pdfid results still stand
        rep.error(f"pikepdf: cannot open: {e}")
    if pdf is not None:
        try:
            for warning in pdf.get_warnings():
                rep.warn(warning)
            doc["encryption"] = encryption_opened(pdf) if pdf.is_encrypted else {"encrypted": False}
            try:
                doc.update(Analysis(rep, pdf).run())
            except Exception as e:  # noqa: BLE001 - keep what pdfid found
                rep.error(f"pikepdf: structural walk failed: {type(e).__name__}: {e}")
            try:
                # qpdf --check equivalent; Python warnings (e.g. a missing
                # JBIG2 decoder) are recorded instead of going to stderr.
                with warnings.catch_warnings(record=True) as caught:
                    warnings.simplefilter("always")
                    problems = pdf.check_pdf_syntax()
                for problem in problems:
                    rep.warn(problem.removeprefix("WARNING: "))
                for c in caught:
                    rep.warn(f"syntax check: {c.message}")
            except Exception as e:  # noqa: BLE001
                rep.warn(f"syntax check failed: {e}")
        finally:
            pdf.close()
    if "actions" in doc:
        doc["actions"] = [a for a in doc["actions"] if a]
    doc["warnings"] = rep.warnings
    doc["errors"] = rep.errors
    doc["heuristics"] = heuristics(doc)
    json.dump(doc, sys.stdout, ensure_ascii=False, default=str)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
