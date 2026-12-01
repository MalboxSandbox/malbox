"""Parser loading and output conversion for the host-config-extractor plugin.

Nothing here imports the Malbox SDK, so the module can be used and tested
outside the daemon. ``main.py`` turns a :class:`Conversion` into a report,
indicators and child artifacts.
"""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import logging
import os
import re
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

from configextractor.frameworks import CAPE, MWCP
from configextractor.frameworks import MACO as _MACO
from configextractor.frameworks.base import Extractor, Framework
from configextractor.main import ConfigExtractor
from maco.model import ExtractorModel
from maco.utils import Base64Decoder

PARSER_DIRS_ENV = "MALBOX_CX_PARSER_DIRS"
"""Environment variable listing parser directories, separated by ``os.pathsep``."""

SKIP_INSTALL_ENV = "MALBOX_CX_SKIP_INSTALL"
"""Set to ``1`` to use pre-built parser virtual environments instead of installing requirements."""

NETWORK_FIELDS = ("http", "tcp", "udp", "dns", "ftp", "smtp", "ssh", "proxy", "icmp")
"""MACO config fields that describe network connections, in display order."""

SUMMARY_FIELDS = ("family", "version", "category", "attack", "campaign_id")
"""MACO config fields shown as key/value details instead of in the raw config."""

_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)[A-Za-z0-9_-]{1,63}(?:\.[A-Za-z0-9_-]{1,63})+\.?$"
)
_UNSAFE_NAME_RE = re.compile(r"[^A-Za-z0-9._-]+")

log = logging.getLogger("host-config-extractor")


class _BytesEncoder(json.JSONEncoder):
    """Encode ``bytes`` the way ``maco.utils.Base64Decoder`` expects them."""

    def default(self, o: Any) -> Any:
        if isinstance(o, bytes):
            return {"__class__": "bytes", "data": base64.b64encode(o).decode()}
        return super().default(o)


class MACO(_MACO):
    """configextractor-py's MACO framework, able to run extractors that return binaries.

    Upstream round-trips the extractor output through ``json.dumps`` without an
    encoder for ``bytes``, so every in-process extractor that returns
    ``binaries`` fails with "Object of type bytes is not JSON serializable".
    The class keeps the upstream name because configextractor-py keys its
    frameworks (and parser results) by class name.
    """

    def run_in_venv(
        self, sample_path: str, extractor: Extractor
    ) -> ExtractorModel | None:
        raw = Framework.run_in_venv(self, sample_path, extractor)
        result = json.loads(json.dumps(raw, cls=_BytesEncoder), cls=Base64Decoder)
        return ExtractorModel(**result) if result else None


class ParserLoadError(RuntimeError):
    """No parser could be loaded; the message says why."""


def parser_dirs_from_env(environ: Mapping[str, str]) -> list[str]:
    """Return the parser directories configured in ``MALBOX_CX_PARSER_DIRS``."""
    raw = environ.get(PARSER_DIRS_ENV, "")
    return [d for d in raw.split(os.pathsep) if d.strip()]


def skip_install_from_env(environ: Mapping[str, str]) -> bool:
    """Return whether ``MALBOX_CX_SKIP_INSTALL`` asks to skip installing parser requirements."""
    return environ.get(SKIP_INSTALL_ENV, "").strip().lower() in ("1", "true", "yes")


def load_extractor(
    parser_dirs: Iterable[str],
    *,
    skip_install: bool = False,
    logger: logging.Logger | None = None,
) -> tuple[ConfigExtractor, list[str]]:
    """Load every parser in ``parser_dirs``.

    Returns the loaded extractor and a list of problems with individual
    directories that were skipped. Raises :class:`ParserLoadError` when no
    parser can be loaded at all.
    """
    logger = logger or log
    dirs = [os.path.abspath(d) for d in parser_dirs]
    if not dirs:
        raise ParserLoadError(
            f"no parser directories configured: set {PARSER_DIRS_ENV} to one or more "
            f"directories separated by '{os.pathsep}'"
        )

    problems: list[str] = []
    usable: list[str] = []
    for d in dirs:
        if not os.path.isdir(d):
            problems.append(f"{d}: not a directory")
        elif not any(os.scandir(d)):
            problems.append(f"{d}: empty")
        else:
            usable.append(d)
    if not usable:
        raise ParserLoadError("no usable parser directory: " + "; ".join(problems))

    def build(dirs_to_load: list[str]) -> ConfigExtractor:
        return ConfigExtractor(
            dirs_to_load,
            logger=logger,
            create_venv=True,
            skip_install=skip_install,
            framework_classes=[MACO, MWCP, CAPE],
        )

    try:
        cx = build(usable)
    except Exception as exc:
        if len(usable) == 1:
            raise ParserLoadError(
                f"loading parsers from {usable[0]} failed: {exc}"
            ) from exc
        # One bad directory fails the whole load; find it and load the rest.
        good: list[str] = []
        for d in usable:
            try:
                build([d])
                good.append(d)
            except Exception as dir_exc:
                problems.append(f"{d}: {dir_exc}")
        if not good:
            raise ParserLoadError(
                "loading parsers failed: " + "; ".join(problems)
            ) from exc
        cx = build(good)

    if not cx.parsers:
        raise ParserLoadError(
            "no MACO, MWCP or CAPE parsers found in " + ", ".join(usable)
        )
    return cx, problems


@dataclass(frozen=True)
class Ioc:
    """An indicator, independent of the SDK's ``Indicator`` type."""

    kind: str
    value: str
    context: str


@dataclass
class ChildArtifact:
    """A binary returned by a parser, to push as a child artifact."""

    name: str
    data: bytes
    relation: str
    datatype: str
    parser: str
    sha256: str


@dataclass
class ParserHit:
    """A parser that returned a configuration."""

    parser_id: str
    name: str
    framework: str
    families: list[str]
    details: list[tuple[str, str]]
    network: dict[str, list[dict[str, Any]]]
    other: dict[str, Any]
    indicators: list[Ioc]
    ttps: list[str]
    artifacts: list[ChildArtifact]


@dataclass
class ParserMiss:
    """A parser that matched or ran but returned no configuration."""

    parser_id: str
    name: str
    framework: str
    yara_hits: list[str]
    exception: str | None


@dataclass
class Conversion:
    """Everything the plugin reports for one sample."""

    hits: list[ParserHit] = field(default_factory=list)
    misses: list[ParserMiss] = field(default_factory=list)
    raw: dict[str, Any] = field(default_factory=dict)

    @property
    def families(self) -> list[str]:
        return _unique(f for hit in self.hits for f in hit.families)

    @property
    def indicators(self) -> list[Ioc]:
        seen: set[tuple[str, str]] = set()
        out: list[Ioc] = []
        for ioc in (i for hit in self.hits for i in hit.indicators):
            if (ioc.kind, ioc.value) not in seen:
                seen.add((ioc.kind, ioc.value))
                out.append(ioc)
        return out

    @property
    def ttps(self) -> list[str]:
        return _unique(t for hit in self.hits for t in hit.ttps)

    @property
    def artifacts(self) -> list[ChildArtifact]:
        seen: set[str] = set()
        out: list[ChildArtifact] = []
        for artifact in (a for hit in self.hits for a in hit.artifacts):
            if artifact.sha256 not in seen:
                seen.add(artifact.sha256)
                out.append(artifact)
        return out

    @property
    def errors(self) -> list[ParserMiss]:
        return [m for m in self.misses if m.exception]


def convert(
    results: Mapping[str, list[Mapping[str, Any]]],
    describe: Callable[[str], Mapping[str, Any]] = lambda _id: {},
) -> Conversion:
    """Convert ``ConfigExtractor.run_parsers`` output into a :class:`Conversion`.

    ``describe(parser_id)`` returns ``ConfigExtractor.get_details`` for a
    parser (used for its display name and sharing classification).
    """
    conversion = Conversion(raw=_sanitize(dict(results)))
    for framework, outputs in results.items():
        for output in outputs:
            parser_id = str(output.get("id", ""))
            info = describe(parser_id) if parser_id else {}
            name = str(info.get("name") or parser_id.rsplit(".", 1)[-1] or "unknown")
            config = output.get("config") or {}
            if not config:
                conversion.misses.append(
                    ParserMiss(
                        parser_id=parser_id,
                        name=name,
                        framework=framework,
                        yara_hits=list(output.get("yara_hits") or []),
                        exception=output.get("exception") or None,
                    )
                )
                continue
            conversion.hits.append(
                _convert_hit(parser_id, name, framework, output, info, config)
            )
    return conversion


def _convert_hit(
    parser_id: str,
    name: str,
    framework: str,
    output: Mapping[str, Any],
    info: Mapping[str, Any],
    config: Mapping[str, Any],
) -> ParserHit:
    families = _as_list(config.get("family"))
    indicators: list[Ioc] = []

    def add(kind: str, value: Any, what: str) -> None:
        if value is None or value == "":
            return
        ioc = Ioc(kind, str(value), f"{name}: {what}")
        if ioc not in indicators:
            indicators.append(ioc)

    for family in families:
        add("attribution.family", family, "family")
    for campaign in _as_list(config.get("campaign_id")):
        add("attribution.campaign", campaign, "campaign_id")

    network: dict[str, list[dict[str, Any]]] = {}
    for fld in NETWORK_FIELDS:
        conns = [dict(c) for c in config.get(fld) or [] if isinstance(c, Mapping)]
        if not conns:
            continue
        network[fld] = [_sanitize(c) for c in conns]
        for conn in conns:
            _network_iocs(fld, conn, add)

    for mutex in config.get("mutex") or []:
        add("host.mutex", mutex, "mutex")
    for pipe in config.get("pipe") or []:
        add("host.pipe_name", pipe, "pipe")
    for exe in config.get("inject_exe") or []:
        add("host.process_name", exe, "inject_exe")
    for path in config.get("paths") or []:
        add(
            "host.file_path", path.get("path"), f"path ({path.get('usage') or 'other'})"
        )
    for reg in config.get("registry") or []:
        add(
            "host.registry_key",
            reg.get("key"),
            f"registry ({reg.get('usage') or 'other'})",
        )
    for service in config.get("service") or []:
        add("host.service_name", service.get("name"), "service")
    for wallet in config.get("cryptocurrency") or []:
        add(
            "crypto.wallet",
            wallet.get("address"),
            f"{wallet.get('coin') or 'wallet'} ({wallet.get('usage')})",
        )

    artifacts = []
    for binary in config.get("binaries") or []:
        data = binary.get("data")
        if isinstance(data, str):
            data = data.encode()
        if not data:
            continue
        datatype = str(binary.get("datatype") or "other")
        sha256 = hashlib.sha256(data).hexdigest()
        artifacts.append(
            ChildArtifact(
                name=f"{_safe_name(name)}_{datatype}_{sha256[:16]}.bin",
                data=data,
                relation="unpacked" if datatype == "payload" else "extracted",
                datatype=datatype,
                parser=name,
                sha256=sha256,
            )
        )

    details: list[tuple[str, str]] = [
        ("Parser", parser_id),
        ("Framework", framework),
        ("Family", ", ".join(families)),
    ]
    if config.get("version"):
        details.append(("Version", str(config["version"])))
    if config.get("category"):
        details.append(("Category", ", ".join(str(c) for c in config["category"])))
    if config.get("campaign_id"):
        details.append(("Campaign", ", ".join(str(c) for c in config["campaign_id"])))
    if output.get("author"):
        details.append(("Author", str(output["author"])))
    if output.get("yara_hits"):
        details.append(("YARA hits", ", ".join(output["yara_hits"])))
    if info.get("classification"):
        details.append(("Sharing", str(info["classification"])))

    consumed = set(SUMMARY_FIELDS) | set(NETWORK_FIELDS) | {"binaries"}
    other = _sanitize({k: v for k, v in config.items() if k not in consumed})
    return ParserHit(
        parser_id=parser_id,
        name=name,
        framework=framework,
        families=families,
        details=details,
        network=network,
        other=other,
        indicators=indicators,
        ttps=_unique(str(t) for t in config.get("attack") or []),
        artifacts=artifacts,
    )


def _network_iocs(
    fld: str, conn: Mapping[str, Any], add: Callable[[str, Any, str], None]
) -> None:
    usage = str(conn.get("usage") or "other")
    if usage == "decoy":
        # Decoy connections exist to mask the real ones; listed, not indicators.
        return
    what = f"{fld} {usage}"
    if fld == "http":
        add("network.url", conn.get("uri"), what)
        add("network.user_agent", conn.get("user_agent"), what)
    if fld in ("tcp", "udp"):
        _host_ioc(conn.get("server_ip"), what, add)
        _host_ioc(conn.get("server_domain"), what, add)
        _port_ioc(conn.get("server_port"), what, add)
    elif fld == "dns":
        _host_ioc(conn.get("ip"), what, add)
        _host_ioc(conn.get("hostname"), what, add)
        _port_ioc(conn.get("port"), what, add)
    else:
        _host_ioc(conn.get("hostname"), what, add)
        _port_ioc(conn.get("port"), what, add)
    if fld == "smtp":
        for addr in [conn.get("mail_from"), *(conn.get("mail_to") or [])]:
            if addr and "@" in str(addr):
                add("network.email", addr, what)


def _host_ioc(host: Any, what: str, add: Callable[[str, Any, str], None]) -> None:
    if not host:
        return
    host = str(host).strip().strip("[]")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        if _HOSTNAME_RE.match(host):
            add("network.domain", host.rstrip(".").lower(), what)
        return
    add("network.ipv4" if ip.version == 4 else "network.ipv6", str(ip), what)


def _port_ioc(port: Any, what: str, add: Callable[[str, Any, str], None]) -> None:
    try:
        number = int(port)
    except (TypeError, ValueError):
        return
    if 0 < number < 65536:
        add("network.port", number, what)


def _sanitize(value: Any) -> Any:
    """Make parser output JSON-safe: bytes become their size and SHA-256."""
    if isinstance(value, bytes):
        return {"size": len(value), "sha256": hashlib.sha256(value).hexdigest()}
    if isinstance(value, Mapping):
        return {str(k): _sanitize(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [_sanitize(v) for v in value]
    if isinstance(value, str):
        return str(value)
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    return str(value)


def _as_list(value: Any) -> list[str]:
    if value is None or value == "":
        return []
    if isinstance(value, (list, tuple)):
        return [str(v) for v in value if v]
    return [str(value)]


def _unique(items: Iterable[str]) -> list[str]:
    return list(dict.fromkeys(items))


def _safe_name(name: str) -> str:
    return _UNSAFE_NAME_RE.sub("_", name).strip("._") or "parser"
