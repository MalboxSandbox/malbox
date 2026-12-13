#!/usr/bin/env python3

"""Host plugin that unpacks formats only Python tooling handles.

Decrypts password-protected Office, PDF and GPG files, unwraps TNEF, ACE and
CaRT containers, extracts RTF objects, and recovers AutoIt, PyInstaller and
Inno Setup payloads from executables. Recovered files are pushed as child
artifacts; the report carries an entries table and extraction heuristics.
"""

import re
import tempfile
from dataclasses import dataclass

import malbox_plugin_sdk as malbox

import unpack_core as core

PLUGIN_NAME = "host-python-unpacker"
PLUGIN_VERSION = "0.1.0"
DEFAULT_MAX_ENTRY = 100 << 20
"""Largest child pushed when the daemon gives no ``max_file_size``."""
HOST_TRANSFER_MAX = 256 << 20
"""Largest file a host plugin can send inline (``HOST_FILE_RESULT_MAX_BYTES``)."""

EXECUTABLE = re.compile(r"executable/windows/(pe32|pe64|dll32|dll64)")
QUIET_WHEN_EMPTY = re.compile(r"executable/.*|code/a3x")
"""Types other plugins already report on: push no report when nothing was found."""


@dataclass
class Outcome:
    """What one task produced; ``labels`` is empty when nothing hit."""

    pushed: int
    rows: list[dict]
    labels: list[str]
    reported: bool


class PythonUnpacker(malbox.HostPlugin):
    def health_check(self) -> malbox.HealthStatus:
        return malbox.HealthStatus.Healthy()

    def analyze_artifact(self, ctx: malbox.Context):
        process(ctx)


def process(ctx: malbox.Context) -> Outcome:
    task = ctx.task()
    artifact = task.artifact or {}
    kind = artifact.get("artifact_type") or ""
    name = artifact.get("name") or task.sample_path.name
    params = task.params
    passwords = core.candidates(params, task.shared, name)
    path = str(task.sample_path)

    with tempfile.TemporaryDirectory(prefix="malbox-pyunpack-") as workdir:
        result = unpack(kind, path, name, passwords, params, workdir)
        if result is None:
            ctx.warn(f"{PLUGIN_NAME}: unsupported artifact type {kind!r}")
            return Outcome(0, [], [], False)
        if result.is_empty() and QUIET_WHEN_EMPTY.fullmatch(kind):
            return Outcome(0, [], [], False)

        max_entry = min(task.max_file_size or DEFAULT_MAX_ENTRY, HOST_TRANSFER_MAX)
        pushed, rows, stopped = push_children(ctx, result.children, max_entry)
        if stopped:
            result.hits.append((core.TRUNCATED, "artifact limit"))

    if result.shared_passwords:
        ctx.shared_put("passwords", result.shared_passwords)
    if result.unsupported:
        ctx.warn(f"{PLUGIN_NAME}: {result.unsupported}")

    view = core.heuristic_view(result.hits)
    ctx.results().push(build_report(result, pushed, rows, view).build())
    return Outcome(pushed, rows, view.labels if view else [], True)


def unpack(
    kind: str, path: str, name: str, passwords: list[str], params: dict, workdir: str
) -> core.Result | None:
    """Run the handler for ``kind``; ``None`` when no handler accepts it."""
    if kind == "document/office/passwordprotected":
        return core.office(path, name, passwords)
    if kind == "document/pdf/passwordprotected":
        return core.pdf(path, name, passwords, workdir)
    if kind == "document/office/rtf":
        return core.rtf(read(path))
    if kind == "archive/tnef":
        return core.tnef(path)
    if kind == "archive/ace":
        return core.ace(path, passwords)
    if kind == "archive/cart":
        return core.cart(path, name)
    if kind in ("gpg/symmetric", "pgp/symmetric"):
        return core.gpg(path, name, passwords, workdir)
    if EXECUTABLE.fullmatch(kind):
        return core.executable(
            path,
            read(path),
            passwords,
            workdir,
            pyinstxtractor_path=str(params.get("pyinstxtractor_path") or ""),
            innoextract_path=str(params.get("innoextract_path") or ""),
        )
    if kind == "code/a3x":
        return core.a3x(read(path))
    return None


def read(path: str) -> bytes:
    with open(path, "rb") as f:
        return f.read()


def push_children(
    ctx: malbox.Context, children: list[core.Child], max_entry: int
) -> tuple[int, list[dict], bool]:
    """Push children until the artifact limit; return (pushed, rows, stopped)."""
    pushed = 0
    rows = []
    stopped = False
    for child in children:
        size = child.size()
        row = {"name": child.name, "size": size}
        rows.append(row)
        if stopped:
            row["status"] = "limit reached"
            continue
        if size > max_entry:
            row["status"] = "skipped (too large)"
            continue
        try:
            ctx.results().push_artifact(
                child.name, data=child.data, path=child.path, relation=child.relation
            )
        except malbox.ArtifactLimitError:
            stopped = True
            row["status"] = "limit reached"
            continue
        pushed += 1
        row["status"] = "extracted"
    return pushed, rows, stopped


def build_report(
    result: core.Result,
    pushed: int,
    rows: list[dict],
    view: core.HeuristicView | None,
) -> malbox.ReportBuilder:
    """The report: entries, container facts, warnings and heuristics."""
    report = malbox.ReportBuilder(PLUGIN_NAME, PLUGIN_VERSION)
    report.display_name("Python Unpacker")
    report.summary(f"extracted {pushed} of {len(rows)} entries")

    blocks = []
    if result.unsupported:
        blocks.append(malbox.Block.callout("warn", result.unsupported))
    if rows:
        blocks.append(
            malbox.Block.table(
                [
                    malbox.Column("name", "Name"),
                    malbox.Column("size", "Size", "number"),
                    malbox.Column("status", "Status"),
                ],
                rows,
            )
        )
    if blocks:
        report.section("entries", "Entries", blocks)

    if result.facts:
        report.section(
            "container",
            "Container",
            [malbox.Block.kv([malbox.KvPair(k, v) for k, v in result.facts.items()])],
        )
    password = result.facts.get("password used")
    if password:
        report.indicator(
            malbox.Indicator(
                "custom.archive.password", password, context="opened the container"
            )
        )

    if view is not None:
        report.section(
            "heuristics",
            "Heuristics",
            [
                malbox.Block.table(
                    [
                        malbox.Column("id", "ID"),
                        malbox.Column("name", "Name"),
                        malbox.Column("score", "Score", "number"),
                        malbox.Column("details", "Details"),
                    ],
                    view.rows,
                )
            ],
        )
        report.labels(view.labels)
        report.verdict(
            malbox.Classification.Suspicious
            if view.suspicious
            else malbox.Classification.Unknown,
            score=view.score,
            confidence=malbox.Confidence.Medium,
        )
    return report


if __name__ == "__main__":
    malbox.run(PythonUnpacker())
