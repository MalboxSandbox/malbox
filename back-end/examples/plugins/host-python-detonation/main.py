#!/usr/bin/env python3

"""Host plugin that runs the whole detonation itself.

``run_detonation`` launches the sample with its detonation package, then
follows the detonation event by event until the root process exits, the
observation window ends, or a peer plugin asks to finish. Along the way it
reacts to custom events other plugins publish with ``ctx.emit``: a
``file.dropped`` event makes it hash the file in the guest, an
``analysis.finished`` event ends the run early. Before returning (which ends
the detonation) it lists the guest's processes with ``exec`` and pushes a
report. ``on_event`` adds timeline notes and records every custom event.

List the plugin in a detonation's ``plugins`` to make it run the detonation.
Use a process creator with the ``exit`` capability (the default
``malbox.agent``) to receive ``ProcessExited``.
"""

import json
import re
import threading
import time
from dataclasses import dataclass, field
from typing import Any

import malbox_plugin_sdk as malbox

PLUGIN_NAME = "host-python-detonation"
PLUGIN_VERSION = "0.1.0"

MAX_WINDOW = 120.0
"""Longest the sample is observed, in seconds, even when the detonation's
timeout leaves more."""
EXEC_TIMEOUT = 30.0
MAX_HASHED = 20
"""Most dropped files hashed per detonation."""

WAIT_KINDS = ["ProcessExited", "Custom"]
"""Events ``run_detonation`` waits for; ``DetonationStopped`` always comes too."""
FILE_DROPPED = "file.dropped"
"""Custom event: ``{"path": "<guest path>"}`` of a file the sample wrote."""
ANALYSIS_FINISHED = "analysis.finished"
"""Custom event: a peer has seen enough; end the run early."""

_SHA256 = re.compile(r"\b[0-9a-fA-F]{64}\b")


# Decisions: what each event means for the run. Pure, so tests feed real
# ``malbox.Event`` values without a daemon.


@dataclass(frozen=True)
class Exited:
    exit_code: int | None


@dataclass(frozen=True)
class Stopped:
    reason: str


@dataclass(frozen=True)
class HashFile:
    path: str


@dataclass(frozen=True)
class Finish:
    source: str


Step = Exited | Stopped | HashFile | Finish | None


def decide(event: malbox.Event, root_pid: int) -> Step:
    """What ``event`` asks the run to do; ``None`` to keep waiting."""
    if event.kind == "DetonationStopped":
        return Stopped(event.reason or "stopped")
    if event.kind == "ProcessExited":
        # pid 0: the process creator reported no pid, so any exit is the root's.
        if root_pid == 0 or event.pid == root_pid:
            return Exited(event.exit_code)
        return None
    if event.kind == "Custom" and event.source != PLUGIN_NAME:
        if event.name == FILE_DROPPED:
            path = event.data.get("path") if isinstance(event.data, dict) else None
            return HashFile(path) if isinstance(path, str) and path else None
        if event.name == ANALYSIS_FINISHED:
            return Finish(event.source or "unknown")
    return None


def is_windows(image: str) -> bool:
    """Whether the sample's program looks like a Windows path."""
    return (
        "\\" in image
        or bool(re.match(r"[A-Za-z]:", image))
        or image.lower().endswith(".exe")
    )


def hash_command(path: str, windows: bool) -> list[str]:
    return ["certutil", "-hashfile", path, "SHA256"] if windows else ["sha256sum", path]


def process_list_command(windows: bool) -> list[str]:
    return ["tasklist", "/v"] if windows else ["ps", "-eo", "pid,ppid,user,args"]


def parse_sha256(stdout: str) -> str | None:
    """The SHA-256 in ``certutil -hashfile`` or ``sha256sum`` output."""
    m = _SHA256.search(stdout)
    return m.group(0).lower() if m else None


# The run.


@dataclass
class Run:
    """What one detonation run observed."""

    package: str
    argv: list[str]
    pid: int
    ended_by: str = "window"
    """``exit``, ``window``, ``finish`` (a peer asked) or ``stopped``."""
    exit_code: int | None = None
    stop_reason: str | None = None
    finished_by: str | None = None
    observed: float = 0.0
    dropped: list[dict[str, Any]] = field(default_factory=list)
    processes: str | None = None


def run(ctx: malbox.Context, detonation: malbox.Detonation) -> Run:
    """Launch the sample, follow events until it is done, then collect."""
    plan = detonation.plan()
    spec = plan["spec"]
    ctx.note(f"launching {plan['package']}")

    # No argv: run the package's prepare steps, then its command line.
    sample = detonation.launch()
    result = Run(
        package=plan["package"], argv=list(spec.get("argv") or []), pid=sample.pid
    )
    windows = is_windows(sample.image)

    window = min(detonation.remaining(), MAX_WINDOW)
    started = time.monotonic()
    deadline = started + window
    while (left := deadline - time.monotonic()) > 0:
        event = detonation.wait(left, WAIT_KINDS)
        if event is None:
            break
        step = decide(event, sample.pid)
        if isinstance(step, Exited):
            result.ended_by, result.exit_code = "exit", step.exit_code
            ctx.note(f"sample exited with code {step.exit_code}")
            break
        if isinstance(step, Stopped):
            result.ended_by, result.stop_reason = "stopped", step.reason
            break
        if isinstance(step, Finish):
            result.ended_by, result.finished_by = "finish", step.source
            ctx.note(f"{step.source} finished the analysis; ending early")
            break
        if isinstance(step, HashFile) and len(result.dropped) < MAX_HASHED:
            result.dropped.append(hash_dropped(detonation, step.path, windows))
    result.observed = time.monotonic() - started
    if result.ended_by == "window":
        ctx.note(f"observation window of {window:.0f} s ended")

    # Once stopped, every request fails with `stopped`: nothing left to collect.
    if result.ended_by != "stopped":
        out = detonation.exec(process_list_command(windows), EXEC_TIMEOUT)
        result.processes = out.stdout
        ctx.note("collected the process list")
    return result


def hash_dropped(
    detonation: malbox.Detonation, path: str, windows: bool
) -> dict[str, Any]:
    out = detonation.exec(hash_command(path, windows), EXEC_TIMEOUT)
    if out.exit_code is None:
        return {"path": path, "sha256": None, "status": "timed out"}
    sha256 = parse_sha256(out.stdout) if out.exit_code == 0 else None
    status = (
        "hashed" if sha256 else (out.stderr.strip() or f"exit code {out.exit_code}")
    )
    return {"path": path, "sha256": sha256, "status": status}


def summary(r: Run) -> str:
    if r.ended_by == "exit":
        return f"sample exited with code {r.exit_code} after {r.observed:.1f} s"
    if r.ended_by == "finish":
        return f"ended after {r.observed:.1f} s at the request of {r.finished_by}"
    if r.ended_by == "stopped":
        return f"detonation stopped ({r.stop_reason}) after {r.observed:.1f} s"
    return f"sample still running when the {r.observed:.0f} s window ended"


def build_report(r: Run, custom: list[dict[str, Any]]) -> malbox.ReportBuilder:
    report = malbox.ReportBuilder(PLUGIN_NAME, PLUGIN_VERSION)
    report.display_name("Detonation Run")
    report.summary(summary(r))

    pairs = [
        malbox.KvPair("package", r.package),
        malbox.KvPair("command line", " ".join(r.argv), mono=True),
        malbox.KvPair("pid", str(r.pid)),
        malbox.KvPair("ended by", r.ended_by),
        malbox.KvPair("observed", f"{r.observed:.1f} s"),
    ]
    if r.ended_by == "exit":
        pairs.append(malbox.KvPair("exit code", str(r.exit_code)))
    if r.stop_reason:
        pairs.append(malbox.KvPair("stop reason", r.stop_reason))
    report.section("run", "Run", [malbox.Block.kv(pairs)])

    if r.dropped:
        report.section(
            "dropped",
            "Dropped files",
            [
                malbox.Block.table(
                    [
                        malbox.Column("path", "Path", "mono"),
                        malbox.Column("sha256", "SHA-256", "hex"),
                        malbox.Column("status", "Status"),
                    ],
                    r.dropped,
                )
            ],
        )
        for row in r.dropped:
            if row["sha256"]:
                report.indicator(
                    malbox.Indicator(
                        "hash.sha256", row["sha256"], context=f"dropped {row['path']}"
                    )
                )
    if custom:
        report.section(
            "events",
            "Custom events",
            [
                malbox.Block.table(
                    [
                        malbox.Column("name", "Event"),
                        malbox.Column("source", "Source"),
                        malbox.Column("data", "Data", "mono"),
                    ],
                    custom,
                )
            ],
            collapsed=True,
        )
    if r.processes is not None:
        report.section(
            "processes",
            "Processes",
            [malbox.Block.code("text", r.processes)],
            collapsed=True,
        )
    return report


class DetonationRunner(malbox.HostPlugin):
    def __init__(self) -> None:
        super().__init__()
        # on_event may run on another thread than run_detonation.
        self._lock = threading.Lock()
        self._custom: list[dict[str, Any]] = []

    def health_check(self) -> malbox.HealthStatus:
        return malbox.HealthStatus.Healthy()

    def on_event(self, ctx: malbox.Context, event: malbox.Event) -> None:
        if event.kind == "DetonationStarted":
            with self._lock:
                self._custom.clear()
        elif event.kind == "SampleCreated":
            # The sample stays suspended until this returns.
            ctx.note(f"sample {event.sample.image} created as pid {event.sample.pid}")
        elif event.kind == "Custom" and event.source != PLUGIN_NAME:
            with self._lock:
                self._custom.append(
                    {
                        "name": event.name,
                        "source": event.source,
                        "data": json.dumps(event.data),
                    }
                )
            ctx.note(f"{event.source} reported {event.name}")

    def custom_events(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._custom)

    def run_detonation(
        self, ctx: malbox.Context, detonation: malbox.Detonation
    ) -> None:
        result = run(ctx, detonation)
        ctx.results().push(build_report(result, self.custom_events()).build())
        # Returning ends the detonation.


if __name__ == "__main__":
    malbox.run(DetonationRunner())
