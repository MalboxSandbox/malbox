"""Format handlers for host-python-unpacker, free of SDK imports.

Every handler returns a :class:`Result`; third-party libraries are imported
lazily so a missing package only disables its own format. Password candidates,
harvesting and the heuristic catalog mirror the Rust ``malbox-plugin-extraction`` crate.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from io import BytesIO
from pathlib import Path
from typing import Any

MAX_CANDIDATES = 256
"""Most candidates :func:`candidates` returns."""
MAX_SLOW_ATTEMPTS = 32
"""Most passwords to try on formats with slow key derivation (GPG)."""
MAX_HARVESTED = 100
"""Most passwords :func:`harvest` returns."""
MAX_TOKEN_TEXT = 200
"""Texts with more whitespace-separated tokens are not split into token candidates."""
MAX_INPUT = 1 << 30
"""Largest single member read into memory."""

PYINSTXTRACTOR_TIMEOUT = 120
INNOEXTRACT_TIMEOUT = 240

_TRIM = "\"'«»“”‘’.,;:()[]<>"
_KEYWORD = re.compile(
    r"\b(?:password|passwort|passwd|pass|pwd|kennwort|mot de passe|contrase(?:ñ|n)a|senha|parola|wachtwoord|hasło|heslo|пароль|密码|パスワード)\b\s*(?:is\s*[:=]|is|:|=|-|：)?\s*(\S+)",
    re.IGNORECASE,
)
_QUOTED = re.compile(r"[\"“«']([^\"”»'\n]{3,64})[\"”»']")
_TAG = re.compile(r"<[^>]+>")

_EXEC_EXTENSIONS = frozenset(
    "exe dll scr com pif bat cmd js jse vbs vbe wsf hta ps1 lnk cpl msi ocx sys".split()
)

AUTOIT_MARKERS = (b"AU3!EA06", b"AU3!EA05")
PYINSTALLER_COOKIE = b"MEI\x0c\x0b\x0a\x0b\x0e"
INNO_MARKER = b"Inno Setup Setup Data ("
_ENTRY_POINT = re.compile(r"Possible entry point: (\S+)")


@dataclass(frozen=True)
class Heuristic:
    """One extraction heuristic; ids, labels, names and scores match ``malbox-plugin-extraction``."""

    id: str
    label: str
    name: str
    score: int


PASSWORD_PROTECTED = Heuristic(
    "ext.password_protected",
    "password-protected",
    "Extracted from a password-protected container",
    10,
)
PASSWORD_FAILED = Heuristic(
    "ext.password_failed",
    "password-unknown",
    "Password-protected content could not be opened",
    20,
)
UNCOMMON_FORMAT = Heuristic(
    "ext.uncommon_format", "uncommon-format", "Uncommon container format", 20
)
EXECUTABLE_IN_DOCUMENT = Heuristic(
    "ext.executable_in_document",
    "executable-in-document",
    "Executable embedded in a document",
    60,
)
INSTALLER = Heuristic("ext.installer", "installer", "Files extracted from an installer", 0)
TRUNCATED = Heuristic(
    "ext.extraction_truncated", "truncated", "Extraction stopped at a limit", 0
)
OFFICE_PASSWORD_REMOVED = Heuristic(
    "ext.office_password_removed",
    "office-password-removed",
    "Password-protected Office document decrypted",
    20,
)
COMPILED_SCRIPT = Heuristic(
    "ext.compiled_script",
    "compiled-script",
    "Script recovered from a compiled executable",
    30,
)

MAX_DETAILS = 10
"""Most details shown per heuristic row."""
SUSPICIOUS_SCORE = 30
"""Score from which the report's verdict is ``Suspicious``."""


@dataclass(frozen=True)
class Child:
    """A file to push; exactly one of ``data`` and ``path`` is set."""

    name: str
    data: bytes | None
    path: str | None
    relation: str

    def size(self) -> int:
        return len(self.data) if self.data is not None else os.path.getsize(self.path)


@dataclass
class Result:
    children: list[Child] = field(default_factory=list)
    hits: list[tuple[Heuristic, str]] = field(default_factory=list)
    facts: dict[str, str] = field(default_factory=dict)
    shared_passwords: list[str] = field(default_factory=list)
    unsupported: str | None = None

    def is_empty(self) -> bool:
        return not (self.children or self.hits or self.unsupported)


@dataclass(frozen=True)
class HeuristicView:
    """What ``Hits::apply`` renders: table rows, labels and the verdict."""

    rows: list[dict[str, Any]]
    labels: list[str]
    score: int
    suspicious: bool


def heuristic_view(hits: list[tuple[Heuristic, str]]) -> HeuristicView | None:
    """Group hits per heuristic in first-hit order; ``None`` when nothing hit."""
    grouped: dict[str, tuple[Heuristic, list[str]]] = {}
    for h, detail in hits:
        grouped.setdefault(h.id, (h, []))[1].append(detail)
    if not grouped:
        return None
    rows = [
        {"id": h.id, "name": h.name, "score": h.score, "details": join_details(d)}
        for h, d in grouped.values()
    ]
    score = max(h.score for h, _ in grouped.values())
    return HeuristicView(
        rows=rows,
        labels=[h.label for h, _ in grouped.values()],
        score=score,
        suspicious=score >= SUSPICIOUS_SCORE,
    )


def join_details(details: list[str]) -> str:
    shown = [d for d in details if d]
    out = "; ".join(shown[:MAX_DETAILS])
    if len(shown) > MAX_DETAILS:
        out += f"; …+{len(shown) - MAX_DETAILS} more"
    return out


def _push_unique(out: list[str], value: str) -> None:
    if value and value not in out:
        out.append(value)


def candidates(
    params: dict[str, Any], shared: dict[str, Any], file_name: str | None
) -> list[str]:
    """Passwords to try: ``shared.passwords``, ``params.passwords``,
    ``params.default_passwords``, then each cumulative ``.``-prefix of the
    file's base name. Deduplicated, capped at :data:`MAX_CANDIDATES`."""
    out: list[str] = []
    for source in (
        shared.get("passwords"),
        params.get("passwords"),
        params.get("default_passwords"),
    ):
        if isinstance(source, list):
            for item in source:
                if isinstance(item, str):
                    _push_unique(out, item)
    if file_name is not None:
        base = re.split(r"[/\\]", file_name)[-1]
        parts = base.split(".")
        for i in range(len(parts)):
            _push_unique(out, ".".join(parts[: i + 1]))
    return out[:MAX_CANDIDATES]


def harvest(text: str) -> list[str]:
    """Password candidates in a message body: keyword captures, quoted strings,
    then (for short texts) every token; each trimmed and kept at 3-64 chars."""
    out: list[str] = []

    def add(raw: str) -> None:
        t = raw.strip(_TRIM)
        if 3 <= len(t) <= 64:
            _push_unique(out, t)

    for m in _KEYWORD.finditer(text):
        add(m.group(1))
    for m in _QUOTED.finditer(text):
        add(m.group(1))
    tokens = text.split()
    if len(tokens) <= MAX_TOKEN_TEXT:
        for t in tokens:
            add(t)
    return out[:MAX_HARVESTED]


def strip_html(html: str) -> str:
    return _TAG.sub(" ", html)


def is_executable_like(name: str | None, data: bytes | None) -> bool:
    if data is not None and data[:2] == b"MZ":
        return True
    if not name:
        return False
    return Path(name.replace("\\", "/")).suffix.lower().lstrip(".") in _EXEC_EXTENSIONS


def stem(name: str) -> str:
    """Base name without its last extension; never empty."""
    base = re.split(r"[/\\]", name)[-1]
    return Path(base).stem or base or "unpacked"


def _text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace").strip("\x00")
    return str(value)


def _missing(pkg: str) -> Result:
    return Result(unsupported=f"python package {pkg} not installed")


def _password_hit(pw: str) -> str:
    return f"password: {pw}"


def office(path: str, name: str, passwords: list[str]) -> Result:
    """Decrypt a password-protected Office document."""
    try:
        import msoffcrypto
        from msoffcrypto.exceptions import DecryptionError, InvalidKeyError
        from msoffcrypto.format.ooxml import OOXMLFile
    except ImportError:
        return _missing("msoffcrypto-tool")
    with open(path, "rb") as f:
        if not msoffcrypto.OfficeFile(f).is_encrypted():
            return Result()
    for pw in passwords:
        with open(path, "rb") as f:
            doc = msoffcrypto.OfficeFile(f)
            out = BytesIO()
            try:
                # Legacy formats verify the password in load_key; OOXML on request.
                if isinstance(doc, OOXMLFile):
                    doc.load_key(password=pw, verify_password=True)
                else:
                    doc.load_key(password=pw)
                doc.decrypt(out)
            except (InvalidKeyError, DecryptionError):
                continue
        return Result(
            children=[Child(name, out.getvalue(), None, "unpacked")],
            hits=[(OFFICE_PASSWORD_REMOVED, _password_hit(pw))],
            facts={"format": "office", "password used": pw},
        )
    return Result(hits=[(PASSWORD_FAILED, name)], facts={"format": "office"})


def pdf(path: str, name: str, passwords: list[str], workdir: str) -> Result:
    """Remove the encryption of a password-protected PDF."""
    try:
        import pikepdf
    except ImportError:
        return _missing("pikepdf")
    for pw in ["", *passwords]:
        try:
            doc = pikepdf.open(path, password=pw)
        except pikepdf.PasswordError:
            continue
        with doc:
            if not doc.is_encrypted:
                return Result()
            out = os.path.join(workdir, f"{stem(name)}.decrypted.pdf")
            doc.save(out)
        facts = {"format": "pdf"}
        if pw:
            facts["password used"] = pw
        detail = _password_hit(pw) if pw else "owner password only"
        return Result(
            children=[Child(Path(out).name, None, out, "unpacked")],
            hits=[(PASSWORD_PROTECTED, detail)],
            facts=facts,
        )
    return Result(hits=[(PASSWORD_FAILED, name)], facts={"format": "pdf"})


def tnef(path: str) -> Result:
    """Extract TNEF (winmail.dat) attachments and harvest body passwords."""
    try:
        import tnefparse
    except ImportError:
        return _missing("tnefparse")
    data = Path(path).read_bytes()
    parsed = tnefparse.TNEF(data)
    result = Result(facts={"format": "tnef"})
    for n, att in enumerate(parsed.attachments):
        name = _text(att.long_filename()) or _text(att.name) or f"attachment_{n}.bin"
        result.children.append(Child(name, bytes(att.data), None, "extracted"))
    body = _text(parsed.body) or strip_html(_text(parsed.htmlbody))
    result.shared_passwords = harvest(body)
    return result


def ace(path: str, passwords: list[str]) -> Result:
    """Extract ACE archive members, trying candidates on encrypted ones."""
    try:
        import acefile
    except ImportError:
        return _missing("acefile")
    result = Result(hits=[(UNCOMMON_FORMAT, "archive/ace")], facts={"format": "ace"})
    working: str | None = None
    with acefile.open(path) as archive:
        for member in archive:
            if member.is_dir() or member.size > MAX_INPUT:
                continue
            if not member.is_enc():
                data = archive.read(member)
            else:
                order = [working, *passwords] if working else passwords
                data = None
                for pw in order:
                    try:
                        data = archive.read(member, pwd=pw)
                    except acefile.AceError:
                        continue
                    if working is None:
                        result.hits.append((PASSWORD_PROTECTED, _password_hit(pw)))
                        result.facts["password used"] = pw
                    working = pw
                    break
                if data is None:
                    result.hits.append((PASSWORD_FAILED, member.filename))
                    continue
            result.children.append(Child(member.filename, data, None, "extracted"))
    return result


def cart(path: str, name: str) -> Result:
    """Unwrap a CaRT container."""
    try:
        import cart as cartlib
    except ImportError:
        return _missing("cart")
    out = BytesIO()
    with open(path, "rb") as f:
        header, footer = cartlib.unpack_stream(f, out)
    meta = {**(footer or {}), **(header or {})}
    inner = _text(meta.get("name")) or stem(name)
    return Result(
        children=[Child(inner, out.getvalue(), None, "unpacked")],
        facts={"format": "cart"},
    )


def gpg(path: str, name: str, passwords: list[str], workdir: str) -> Result:
    """Decrypt a symmetric GPG/PGP message."""
    try:
        import gnupg
    except ImportError:
        return _missing("python-gnupg")
    if shutil.which("gpg") is None:
        return Result(unsupported="gpg not installed")
    home = os.path.join(workdir, "gnupg")
    os.makedirs(home, mode=0o700, exist_ok=True)
    gpg_ = gnupg.GPG(gnupghome=home)
    out = os.path.join(workdir, stem(name))
    for pw in passwords[:MAX_SLOW_ATTEMPTS]:
        with open(path, "rb") as f:
            status = gpg_.decrypt_file(f, passphrase=pw, output=out)
        if status.ok:
            return Result(
                children=[Child(stem(name), None, out, "unpacked")],
                hits=[(PASSWORD_PROTECTED, _password_hit(pw))],
                facts={"format": "gpg", "password used": pw},
            )
    return Result(hits=[(PASSWORD_FAILED, name)], facts={"format": "gpg"})


def rtf(data: bytes) -> Result:
    """Extract objects embedded in an RTF document."""
    try:
        from oletools import rtfobj
    except ImportError:
        return _missing("oletools")
    parser = rtfobj.RtfObjParser(data)
    parser.parse()
    result = Result(facts={"format": "rtf"})
    for n, obj in enumerate(parser.objects):
        if obj.is_package:
            name = _text(obj.filename) or f"rtf_object_{n}.bin"
            payload = obj.olepkgdata
        elif obj.is_ole:
            name, payload = f"rtf_object_{n}.ole", obj.oledata
        else:
            name, payload = f"rtf_object_{n}.bin", obj.rawdata
        if not payload:
            continue
        result.children.append(Child(name, bytes(payload), None, "extracted"))
        if is_executable_like(name, payload):
            result.hits.append((EXECUTABLE_IN_DOCUMENT, name))
    return result


def _find_tool(param: str, default: str) -> str | None:
    if param:
        return param if os.access(param, os.X_OK) else None
    return shutil.which(default)


def executable(
    path: str,
    data: bytes,
    passwords: list[str],
    workdir: str,
    pyinstxtractor_path: str = "",
    innoextract_path: str = "",
) -> Result:
    """Recover AutoIt scripts, PyInstaller entry points or Inno Setup files."""
    if any(m in data for m in AUTOIT_MARKERS):
        return _autoit(data)
    if PYINSTALLER_COOKIE in data:
        return _pyinstaller(path, workdir, pyinstxtractor_path)
    if INNO_MARKER in data:
        return _inno(path, passwords, workdir, innoextract_path)
    return Result()


def a3x(data: bytes) -> Result:
    """Recover the script of a compiled AutoIt (.a3x) file."""
    return _autoit(data)


def _autoit(data: bytes) -> Result:
    try:
        import autoit_ripper
    except ImportError:
        return _missing("autoit-ripper")
    scripts = autoit_ripper.extract(data=data) or []
    if not scripts:
        return Result()
    return Result(
        children=[Child(name, content, None, "unpacked") for name, content in scripts],
        hits=[(COMPILED_SCRIPT, "autoit")],
        facts={"format": "autoit"},
    )


def _pyinstaller(path: str, workdir: str, tool_param: str) -> Result:
    tool = _find_tool(tool_param, "pyinstxtractor-ng")
    if tool is None:
        return Result(unsupported="pyinstxtractor-ng not installed")
    run_dir = os.path.join(workdir, "pyinstaller")
    os.makedirs(run_dir, exist_ok=True)
    copy = os.path.join(run_dir, "sample.exe")
    shutil.copyfile(path, copy)
    proc = subprocess.run(
        [tool, copy],
        cwd=run_dir,
        capture_output=True,
        text=True,
        errors="replace",
        timeout=PYINSTXTRACTOR_TIMEOUT,
        check=False,
    )
    out_dir = Path(f"{copy}_extracted")
    children = []
    for entry in _ENTRY_POINT.findall(proc.stdout):
        file = out_dir / entry
        if file.is_file():
            children.append(Child(entry, None, str(file), "unpacked"))
    if not children:
        return Result()
    return Result(
        children=children,
        hits=[(COMPILED_SCRIPT, "pyinstaller")],
        facts={"format": "pyinstaller"},
    )


def _inno(path: str, passwords: list[str], workdir: str, tool_param: str) -> Result:
    tool = _find_tool(tool_param, "innoextract")
    if tool is None:
        return Result(unsupported="innoextract not installed")
    out_dir = os.path.join(workdir, "inno")
    used: str | None = None
    for pw in [None, *passwords[:MAX_SLOW_ATTEMPTS]]:
        shutil.rmtree(out_dir, ignore_errors=True)
        os.makedirs(out_dir)
        cmd = [tool, "--silent", "--extract", "--output-dir", out_dir]
        if pw is not None:
            cmd += ["--password", pw]
        proc = subprocess.run(
            [*cmd, path],
            capture_output=True,
            timeout=INNOEXTRACT_TIMEOUT,
            check=False,
        )
        if proc.returncode == 0:
            used = pw
            break
    else:
        return Result(hits=[(PASSWORD_FAILED, "inno setup")], facts={"format": "inno"})
    root = Path(out_dir)
    children = [
        Child(f.relative_to(root).as_posix(), None, str(f), "extracted")
        for f in sorted(root.rglob("*"))
        if f.is_file() and not f.is_symlink()
    ]
    result = Result(children=children, facts={"format": "inno"})
    if children:
        result.hits.append((INSTALLER, "inno setup"))
    if used:
        result.hits.append((PASSWORD_PROTECTED, _password_hit(used)))
        result.facts["password used"] = used
    return result
