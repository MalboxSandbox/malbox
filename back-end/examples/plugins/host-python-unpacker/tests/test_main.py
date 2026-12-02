import importlib
import io
from pathlib import Path

import pytest

import unpack_core as core

malbox = pytest.importorskip("malbox_plugin_sdk", exc_type=ImportError)
main = importlib.import_module("main")


class FakeResults:
    def __init__(self, limit):
        self.limit = limit
        self.artifacts = []
        self.results = []

    def push_artifact(self, name, data=None, path=None, relation="extracted"):
        if len(self.artifacts) >= self.limit:
            raise malbox.ArtifactLimitError("artifact limit reached")
        self.artifacts.append((name, data, path, relation))

    def push(self, result):
        self.results.append(result)


class FakeTask:
    def __init__(self, sample_path, artifact_type, params=None, max_file_size=None):
        self.sample_path = Path(sample_path)
        self.artifact = {"artifact_type": artifact_type, "name": self.sample_path.name}
        self.params = params or {}
        self.shared = {}
        self.max_file_size = max_file_size


class FakeContext:
    def __init__(self, task, limit=10):
        self._task = task
        self._results = FakeResults(limit)
        self.shared = {}
        self.warnings = []

    def task(self):
        return self._task

    def results(self):
        return self._results

    def shared_put(self, key, value):
        self.shared[key] = value

    def warn(self, message):
        self.warnings.append(message)


def test_health_check_ready():
    assert main.PythonUnpacker().health_check().is_ready


def test_artifact_limit_stops_and_labels_truncated(tmp_path, monkeypatch):
    children = [core.Child(f"f{i}.bin", bytes([i]), None, "extracted") for i in range(3)]
    monkeypatch.setattr(
        main, "unpack", lambda *args: core.Result(children=list(children))
    )
    ctx = FakeContext(FakeTask(tmp_path / "x.ace", "archive/ace"), limit=1)

    outcome = main.process(ctx)

    assert [a[0] for a in ctx.results().artifacts] == ["f0.bin"]
    assert [r["status"] for r in outcome.rows] == [
        "extracted",
        "limit reached",
        "limit reached",
    ]
    assert "truncated" in outcome.labels
    [report] = ctx.results().results
    assert isinstance(report, malbox.PluginResult)


def test_oversized_child_is_skipped(tmp_path, monkeypatch):
    big = core.Child("big.bin", b"x" * 11, None, "extracted")
    monkeypatch.setattr(main, "unpack", lambda *args: core.Result(children=[big]))
    ctx = FakeContext(FakeTask(tmp_path / "x.ace", "archive/ace", max_file_size=10))
    outcome = main.process(ctx)
    assert ctx.results().artifacts == []
    assert outcome.rows[0]["status"] == "skipped (too large)"


def test_plain_executable_pushes_no_report(tmp_path):
    sample = tmp_path / "plain.exe"
    sample.write_bytes(b"MZ" + b"\0" * 510)
    ctx = FakeContext(FakeTask(sample, "executable/windows/pe32"))
    outcome = main.process(ctx)
    assert not outcome.reported
    assert ctx.results().results == []


def test_cart_task_end_to_end(tmp_path):
    cart = pytest.importorskip("cart", exc_type=ImportError)
    packed = io.BytesIO()
    cart.pack_stream(io.BytesIO(b"inner"), packed, {"name": "inner.txt"})
    sample = tmp_path / "inner.cart"
    sample.write_bytes(packed.getvalue())
    ctx = FakeContext(FakeTask(sample, "archive/cart"))

    main.process(ctx)

    assert ctx.results().artifacts == [("inner.txt", b"inner", None, "unpacked")]
    assert len(ctx.results().results) == 1


def test_harvested_passwords_shared(tmp_path, monkeypatch):
    monkeypatch.setattr(
        main,
        "unpack",
        lambda *args: core.Result(
            children=[core.Child("a.zip", b"PK", None, "extracted")],
            shared_passwords=["abc123"],
        ),
    )
    ctx = FakeContext(FakeTask(tmp_path / "winmail.dat", "archive/tnef"))
    main.process(ctx)
    assert ctx.shared == {"passwords": ["abc123"]}
