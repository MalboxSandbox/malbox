from pathlib import Path
from typing import Any, Literal, TypeAlias

from ._catalogue import ArtifactRelation as _ArtifactRelation
from ._catalogue import CalloutLevel as CalloutLevel
from ._catalogue import Classification as Classification
from ._catalogue import Confidence as Confidence
from ._catalogue import EventKind as EventKind
from ._catalogue import FailureCode as FailureCode
from ._catalogue import GapCode as GapCode
from ._catalogue import TreeStyle as TreeStyle

ColumnType: TypeAlias = Literal["string", "number", "bool", "datetime", "mono", "hex", "link"]

PLUGIN_API: str
"""Plugin API (``"MAJOR.MINOR"``) this SDK implements; declare it as ``[plugin] api`` in plugin.toml."""

class TaskInfo:
    @property
    def id(self) -> int: ...
    @property
    def sample_path(self) -> Path: ...
    @property
    def config(self) -> dict[str, str]: ...
    def sample_bytes(self) -> bytes: ...
    def config_value(self, key: str) -> str | None: ...
    @property
    def job_id(self) -> int | None: ...
    @property
    def artifact(self) -> dict[str, Any] | None: ...
    @property
    def deep_scan(self) -> bool: ...
    @property
    def max_file_size(self) -> int | None: ...
    @property
    def remaining_bytes(self) -> int | None: ...
    @property
    def ancestry(self) -> list[dict[str, Any]]: ...
    @property
    def shared(self) -> dict[str, Any]: ...
    @property
    def params(self) -> dict[str, Any]: ...
    @property
    def indicators(self) -> list[dict[str, Any]]: ...
    def report_index(self) -> list[dict[str, Any]]: ...
    def report(self, report_id: int) -> dict[str, Any]: ...

class ArtifactLimitError(RuntimeError): ...

class TaskError(Exception):
    """Raise it in a handler to fail the task with a failure code, shown to the
    user next to the message. ``unavailable`` runs the job again. Any other
    exception fails the task with ``plugin_error``. An unknown code raises
    ``ValueError``."""

    code: FailureCode
    message: str
    def __init__(self, code: FailureCode, message: str) -> None: ...

def _validate_artifact_args(data: bytes | None, path: str | Path | None, relation: str) -> None: ...

class ResultSink:
    def push(self, result: PluginResult) -> None: ...
    def push_log(self, result: PluginResult) -> None:
        """Push a diagnostic log of this job, stored with the job and never as an artifact."""
    def push_json(self, name: str, data: bytes) -> None: ...
    def push_bytes(self, name: str, data: bytes) -> None: ...
    def push_file(self, name: str, path: str | Path) -> None: ...
    def push_all(self, results: list[PluginResult]) -> None: ...
    def push_artifact(
        self,
        name: str,
        data: bytes | None = None,
        path: str | Path | None = None,
        relation: _ArtifactRelation = "extracted",
        analyze: bool | None = None,
        allow_dynamic_recursion: bool = False,
    ) -> None: ...

class Context:
    def task(self) -> TaskInfo: ...
    def results(self) -> ResultSink: ...
    def progress(self, pct: float, message: str) -> None: ...
    def emit(self, kind: str, data: Any) -> None:
        """Publish a custom event into the current detonation; every plugin
        taking part receives it as a ``Custom`` event."""
    def note(self, text: str) -> None:
        """Add ``<plugin>: <text>`` to the detonation timeline. Only during a
        detonation."""
    def warn(self, message: str) -> None: ...
    def mark_collected(self, path: str | Path) -> None: ...
    def shared_put(self, key: str, value: Any) -> None: ...
    def drop_artifact(self) -> None: ...

class Event:
    """An event delivered to ``HostPlugin.on_event``."""

    @property
    def kind(self) -> EventKind: ...
    @property
    def id(self) -> int | None:
        """Task id of task events, plugin id of plugin events."""
    @property
    def sample(self) -> SampleProcess | None:
        """The sample process of ``SampleCreated``."""
    @property
    def pid(self) -> int | None:
        """Process id of ``SampleCreated`` and ``ProcessExited``."""
    @property
    def exit_code(self) -> int | None:
        """Exit code of ``ProcessExited``, when the guest reported one."""
    @property
    def phase(self) -> Literal["begin", "done"] | None:
        """Phase of ``Reboot``."""
    @property
    def reason(self) -> str | None:
        """Why the detonation ended, for ``DetonationStopped``."""
    @property
    def name(self) -> str | None:
        """Kind of a ``Custom`` event."""
    @property
    def source(self) -> str | None:
        """Publisher of a ``Custom`` event; ``malbox`` for the daemon."""
    @property
    def data(self) -> Any:
        """Payload of a ``Custom`` event."""
    @staticmethod
    def task_created(task_id: int) -> Event: ...
    @staticmethod
    def task_starting(task_id: int) -> Event: ...
    @staticmethod
    def task_completed(task_id: int) -> Event: ...
    @staticmethod
    def task_failed(task_id: int) -> Event: ...
    @staticmethod
    def task_canceled(task_id: int) -> Event: ...
    @staticmethod
    def plugin_started(plugin_id: int) -> Event: ...
    @staticmethod
    def plugin_stopped(plugin_id: int) -> Event: ...
    @staticmethod
    def config_reloaded() -> Event: ...
    @staticmethod
    def detonation_started() -> Event: ...
    @staticmethod
    def sample_created(pid: int, image: str, suspended: bool) -> Event: ...
    @staticmethod
    def process_exited(pid: int, exit_code: int | None = None) -> Event: ...
    @staticmethod
    def reboot(phase: Literal["begin", "done"]) -> Event: ...
    @staticmethod
    def detonation_stopped(reason: str) -> Event: ...
    @staticmethod
    def custom(name: str, source: str, data: Any) -> Event: ...

class HealthStatus:
    @property
    def is_ready(self) -> bool: ...
    @property
    def reason(self) -> str: ...
    @staticmethod
    def Healthy() -> HealthStatus: ...
    @staticmethod
    def Degraded(reason: str) -> HealthStatus: ...
    @staticmethod
    def Unhealthy(reason: str) -> HealthStatus: ...

class PluginResult:
    @property
    def name(self) -> str: ...
    @staticmethod
    def json(name: str, data: Any) -> PluginResult: ...
    @staticmethod
    def bytes(name: str, data: bytes) -> PluginResult: ...
    @staticmethod
    def file(name: str, path: str | Path) -> PluginResult: ...

class Indicator:
    def __init__(
        self,
        kind: str,
        value: str,
        context: str | None = None,
        first_seen: str | None = None,
    ) -> None:
        """Create an indicator.

        ``kind`` is a typed dotted kind such as ``hash.sha256``,
        ``network.ipv4``, or ``custom.<name>``; raises ValueError otherwise.
        """
    @property
    def kind(self) -> str: ...
    @property
    def value(self) -> str: ...
    @property
    def context(self) -> str | None: ...
    @property
    def first_seen(self) -> str | None: ...

class Ttp:
    def __init__(self, id: str, name: str, evidence: str | None = None) -> None: ...
    @property
    def id(self) -> str: ...
    @property
    def name(self) -> str: ...
    @property
    def evidence(self) -> str | None: ...

class ArtifactRef:
    def __init__(
        self, result_name: str, kind: str, description: str | None = None
    ) -> None: ...
    @property
    def result_name(self) -> str: ...
    @property
    def kind(self) -> str: ...
    @property
    def description(self) -> str | None: ...

class KvPair:
    def __init__(self, key: str, value: str, mono: bool = False) -> None: ...
    @property
    def key(self) -> str: ...
    @property
    def value(self) -> str: ...
    @property
    def mono(self) -> bool: ...

class Column:
    def __init__(self, key: str, label: str, type: ColumnType = "string") -> None: ...
    @property
    def key(self) -> str: ...
    @property
    def label(self) -> str: ...
    @property
    def col_type(self) -> str: ...

class Block:
    @staticmethod
    def markdown(text: str) -> Block: ...
    @staticmethod
    def callout(level: CalloutLevel, text: str) -> Block: ...
    @staticmethod
    def heading(level: int, text: str) -> Block: ...
    @staticmethod
    def divider() -> Block: ...
    @staticmethod
    def kv(pairs: list[KvPair]) -> Block: ...
    @staticmethod
    def table(
        columns: list[Column],
        rows: list[dict[str, Any]],
        sortable: bool = False,
        searchable: bool = False,
    ) -> Block: ...
    @staticmethod
    def code(language: str, text: str) -> Block: ...
    @staticmethod
    def json(data: Any, collapsed: bool = False) -> Block: ...
    @staticmethod
    def hex(bytes_b64: str, offset: int) -> Block: ...
    @staticmethod
    def image(artifact: str, caption: str | None = None) -> Block: ...
    @staticmethod
    def download(artifact: str, label: str) -> Block: ...
    @staticmethod
    def iocs(items: list[Indicator]) -> Block: ...
    @staticmethod
    def ttps(items: list[Ttp]) -> Block: ...
    @staticmethod
    def tree(nodes: list[TreeNode], style: TreeStyle | None = None) -> Block: ...
    @staticmethod
    def timeline(events: list[TimelineEvent]) -> Block: ...
    @staticmethod
    def graph(nodes: list[GraphNode], edges: list[GraphEdge]) -> Block: ...

class TreeNode:
    def __init__(
        self, label: str, children: list[TreeNode] | None = None, meta: Any = None
    ) -> None: ...
    @property
    def label(self) -> str: ...

class TimelineEvent:
    def __init__(
        self,
        ts: str,
        label: str,
        severity: str | None = None,
        meta: Any = None,
    ) -> None: ...
    @property
    def ts(self) -> str: ...
    @property
    def label(self) -> str: ...
    @property
    def severity(self) -> str | None: ...

class GraphNode:
    def __init__(self, id: str, label: str, meta: Any = None) -> None: ...
    @property
    def id(self) -> str: ...
    @property
    def label(self) -> str: ...

class GraphEdge:
    def __init__(
        self, from_node: str, to_node: str, label: str | None = None
    ) -> None: ...
    @property
    def from_node(self) -> str: ...
    @property
    def to_node(self) -> str: ...
    @property
    def label(self) -> str | None: ...

class ReportSource:
    def __init__(
        self,
        id: str,
        display_name: str | None = None,
        version: str | None = None,
        summary: str | None = None,
        verdict: Classification | None = None,
        score: int | None = None,
        confidence: Confidence | None = None,
        failed: bool = False,
    ) -> None: ...
    @property
    def id(self) -> str: ...
    @property
    def display_name(self) -> str | None: ...
    @property
    def failed(self) -> bool: ...

class ReportView:
    """A top-level page tab the plugin adds to the report; sections join it with
    ``ReportBuilder.section(..., view=id)``. ``icon`` names a frontend icon
    (e.g. ``"list"``, ``"globe"``, ``"shield"``); unknown names show a generic one."""

    def __init__(self, id: str, title: str, icon: str | None = None) -> None: ...
    @property
    def id(self) -> str: ...
    @property
    def title(self) -> str: ...
    @property
    def icon(self) -> str | None: ...

class Gap:
    """One thing missing from an otherwise completed analysis, e.g.
    ``Gap("event_limit", "4 events were not evaluated", count=4)``. Any gap marks
    the task as incomplete, so declare one only when results a user would expect are
    missing, and only where the data was lost. ``setting`` names the setting or
    parameter that raises the limit, ``source`` and ``section`` the ids of the
    ``ReportSource`` and section concerned. An unknown code raises ``ValueError``."""

    def __init__(
        self,
        code: GapCode,
        message: str,
        count: int | None = None,
        setting: str | None = None,
        source: str | None = None,
        section: str | None = None,
    ) -> None: ...
    @property
    def code(self) -> GapCode: ...
    @property
    def message(self) -> str: ...
    @property
    def count(self) -> int | None: ...
    @property
    def setting(self) -> str | None: ...
    @property
    def source(self) -> str | None: ...
    @property
    def section(self) -> str | None: ...

class Section:
    """A nested sub-section, passed as ``children`` to ``ReportBuilder.section`` or
    another ``Section``; rendered after its parent's blocks. It inherits the
    parent's ``source`` and ``view``. Ids are unique across the whole report."""

    def __init__(
        self,
        id: str,
        title: str,
        blocks: list[Block],
        collapsed: bool = False,
        children: list[Section] | None = None,
    ) -> None: ...
    @property
    def id(self) -> str: ...
    @property
    def title(self) -> str: ...
    @property
    def collapsed(self) -> bool: ...
    @property
    def children(self) -> list[Section]: ...

class ReportBuilder:
    def __init__(self, plugin_id: str, plugin_version: str) -> None: ...
    def display_name(self, name: str) -> ReportBuilder: ...
    def summary(self, summary: str) -> ReportBuilder: ...
    def verdict(
        self,
        classification: Classification,
        score: int | None = None,
        confidence: Confidence | None = None,
    ) -> ReportBuilder: ...
    def labels(self, labels: list[str]) -> ReportBuilder: ...
    def indicator(self, indicator: Indicator) -> ReportBuilder: ...
    def ttp(self, ttp: Ttp) -> ReportBuilder: ...
    def artifact(self, artifact: ArtifactRef) -> ReportBuilder: ...
    def source(self, source: ReportSource) -> ReportBuilder: ...
    def view(self, view: ReportView) -> ReportBuilder:
        """Add a top-level page tab; sections join it with ``section(..., view=id)``."""
    def gap(self, gap: Gap) -> ReportBuilder:
        """Declare something the analysis is missing; marks the task as incomplete."""
    def section(
        self,
        id: str,
        title: str,
        blocks: list[Block],
        source: str | None = None,
        collapsed: bool = False,
        view: str | None = None,
        topic: str | None = None,
        children: list[Section] | None = None,
    ) -> ReportBuilder:
        """Append a top-level section. ``view`` shows it in that ``ReportView`` tab
        instead of the plugin's analysis tab; ``topic`` (e.g. ``"network"``,
        ``"capabilities"``) groups it with other plugins' sections on the report page;
        ``children`` nests sub-sections under it, which inherit its topic."""
    def raw(self, value: Any) -> ReportBuilder: ...
    def build(self) -> PluginResult: ...

class SectionBuilder:
    def __init__(self) -> None: ...
    def block(self, block: Block) -> SectionBuilder: ...
    def get_blocks(self) -> list[Block]: ...

class SampleProcess:
    """A process launched in the guest."""

    def __init__(self, pid: int, image: str, suspended: bool) -> None: ...
    @property
    def pid(self) -> int: ...
    @property
    def image(self) -> str: ...
    @property
    def suspended(self) -> bool: ...

class LaunchOutcome:
    """A process ``HostPlugin.create_process`` started in the guest."""

    def __init__(self, pid: int, suspended: bool) -> None: ...
    @property
    def pid(self) -> int: ...
    @property
    def suspended(self) -> bool:
        """Whether the process is still stopped and needs ``resume_process``."""

class ExecOutput:
    """Result of a command run in the guest with ``Detonation.exec``."""

    def __init__(
        self,
        exit_code: int | None,
        stdout: str,
        stderr: str,
        truncated: bool,
    ) -> None: ...
    @property
    def exit_code(self) -> int | None: ...
    @property
    def stdout(self) -> str: ...
    @property
    def stderr(self) -> str: ...
    @property
    def truncated(self) -> bool: ...

class Detonation:
    """The detonation a host plugin runs in ``HostPlugin.run_detonation``.

    Only valid inside ``run_detonation``, on the thread running it. A refused
    or failed request raises ``RuntimeError("<code>: <message>")``; an
    operation the daemon does not support raises ``NotImplementedError``.
    """

    def plan(self) -> dict[str, Any]:
        """Return ``{"package": name, "spec": launch spec}``."""
    def run_package(self) -> None:
        """Run the resolved detonation package as the daemon does without a
        runner: launch it, apply its rules, and return once the detonation
        has stopped."""
    def launch(
        self,
        argv: list[str] | None = None,
        cwd: str | None = None,
        env: dict[str, str] | None = None,
    ) -> SampleProcess:
        """Launch ``argv`` in the guest, or the resolved package spec when
        called without arguments. ``cwd`` and ``env`` require ``argv``."""
    def exec(self, argv: list[str], timeout: float = 60.0) -> ExecOutput: ...
    def push_file(self, host_path: str | Path, guest_name: str) -> None: ...
    def kill(self, pid: int) -> None: ...
    def reboot(self) -> None: ...
    def wait(
        self,
        timeout: float = 0.0,
        kinds: list[EventKind] | None = None,
    ) -> Event | None:
        """Wait up to ``timeout`` seconds for an event whose kind is in
        ``kinds`` (any kind when omitted); ``None`` when the wait timed out.
        ``DetonationStopped`` is returned whatever ``kinds`` says. An unknown
        kind raises ``ValueError``."""
    def remaining(self) -> float:
        """Seconds left in the observation window."""
    def stop(self) -> None: ...
    def input(self, action: Any) -> None: ...
    def screenshot(self) -> bytes: ...

class HostPlugin:
    """Base class of Python host plugins.

    A plugin does a job by overriding its method; the base class versions
    raise ``NotImplementedError``. A plugin that overrides ``create_process``
    must also override ``resume_process``; ``run`` raises ``TypeError`` otherwise.
    """

    def __init__(self) -> None: ...
    def on_start(self, config: dict[str, str]) -> None: ...
    def on_stop(self) -> None: ...
    def on_event(self, ctx: Context, event: Event) -> None:
        """Handle a system or detonation event; check ``event.kind``. The
        sample is not launched before the ``DetonationStarted`` handler has
        returned, nor resumed before the ``SampleCreated`` one has."""
    def health_check(self) -> HealthStatus: ...
    def analyze_artifact(self, ctx: Context) -> None:
        """Job: analyze the artifact ``ctx`` describes."""
    def run_detonation(self, ctx: Context, detonation: Detonation) -> None:
        """Job: run the whole detonation; returning ends it."""
    def create_process(self, ctx: Context, spec: dict[str, Any]) -> LaunchOutcome:
        """Job: create the sample process in the guest from outside it.
        ``spec`` has keys ``argv``, ``cwd``, ``env``, ``suspended``, ``sample``."""
    def resume_process(self, ctx: Context, pid: int) -> None:
        """Resume process ``pid`` that ``create_process`` created suspended."""

def run(
    plugin: HostPlugin,
    name: str | None = None,
    version: str | None = None,
) -> None: ...

def trace(message: str) -> None: ...
def debug(message: str) -> None: ...
def info(message: str) -> None: ...
def warn(message: str) -> None: ...
def error(message: str) -> None: ...
