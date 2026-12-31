import importlib
import json
import shutil
from pathlib import Path

import pytest

from configextractor_host import (
    PARSER_DIRS_ENV,
    Ioc,
    ParserLoadError,
    convert,
    load_extractor,
    parser_dirs_from_env,
    skip_install_from_env,
)

FIXTURE_PARSERS = Path(__file__).resolve().parent / "cx_parsers"
PARSER_ID = "cx_parsers.marker_family.MarkerFamily"


@pytest.fixture(scope="module")
def cx(tmp_path_factory):
    parsers = tmp_path_factory.mktemp("parsers") / "cx_parsers"
    shutil.copytree(FIXTURE_PARSERS, parsers)
    extractor, problems = load_extractor([str(parsers)])
    assert problems == []
    return extractor


@pytest.fixture(scope="module")
def marker_conversion(cx, tmp_path_factory):
    sample = tmp_path_factory.mktemp("samples") / "sample.bin"
    sample.write_bytes(b"\x00junk MALBOX_CX_MARKER junk\x00")
    results = cx.run_parsers(str(sample), timeout=30)
    return results, convert(results, lambda pid: cx.get_details(cx.parsers[pid]))


def test_loads_fixture_parser(cx):
    assert list(cx.parsers) == [PARSER_ID]
    assert cx.parsers[PARSER_ID].framework == "MACO"


def test_marker_sample_yields_one_config(marker_conversion):
    results, conversion = marker_conversion
    assert list(results) == ["MACO"]
    assert conversion.misses == []
    assert len(conversion.hits) == 1
    hit = conversion.hits[0]
    assert hit.parser_id == PARSER_ID
    assert hit.name == "MarkerFamily"
    assert hit.framework == "MACO"
    assert hit.families == ["markerfam"]
    assert conversion.families == ["markerfam"]
    assert conversion.ttps == ["T1071"]
    details = dict(hit.details)
    assert details["Family"] == "markerfam"
    assert details["Version"] == "1.0"
    assert details["YARA hits"] == "MarkerFamily"
    assert details["Sharing"] == "TLP:CLEAR"


def test_marker_sample_indicators(marker_conversion):
    _, conversion = marker_conversion
    found = {(i.kind, i.value) for i in conversion.indicators}
    assert found == {
        ("attribution.family", "markerfam"),
        ("network.url", "http://evil.example.com:8080/gate.php"),
        ("network.domain", "evil.example.com"),
        ("network.port", "8080"),
        ("network.ipv4", "10.1.2.3"),
        ("network.port", "4444"),
        ("host.mutex", "Global\\markerfam"),
    }
    url = next(i for i in conversion.indicators if i.kind == "network.url")
    assert url.context == "MarkerFamily: http c2"


def test_marker_sample_network_and_other_data(marker_conversion):
    _, conversion = marker_conversion
    hit = conversion.hits[0]
    assert list(hit.network) == ["http", "tcp"]
    assert hit.network["http"][0]["hostname"] == "evil.example.com"
    assert hit.network["tcp"][0] == {
        "server_ip": "10.1.2.3",
        "server_port": 4444,
        "usage": "c2",
    }
    assert hit.other == {"mutex": ["Global\\markerfam"]}


def test_marker_sample_binary_becomes_unpacked_artifact(marker_conversion):
    _, conversion = marker_conversion
    [artifact] = conversion.artifacts
    assert artifact.data == b"MZ-payload"
    assert artifact.relation == "unpacked"
    assert artifact.datatype == "payload"
    assert artifact.name == f"MarkerFamily_payload_{artifact.sha256[:16]}.bin"


def test_raw_output_is_json_safe(marker_conversion):
    _, conversion = marker_conversion
    raw = json.loads(json.dumps(conversion.raw))
    [binary] = raw["MACO"][0]["config"]["binaries"]
    assert binary["data"] == {"size": 10, "sha256": conversion.artifacts[0].sha256}


def test_clean_sample_yields_nothing(cx, tmp_path):
    sample = tmp_path / "clean.bin"
    sample.write_bytes(b"nothing to see here")
    results = cx.run_parsers(str(sample), timeout=30)
    assert results == {}
    conversion = convert(results)
    assert (
        conversion.hits == [] and conversion.misses == [] and conversion.artifacts == []
    )


def test_convert_records_exceptions_and_empty_matches():
    results = {
        "CAPE": [
            {"id": "cape.Broken", "yara_hits": ["Broken"], "exception": "boom"},
            {"id": "cape.Quiet", "yara_hits": ["Quiet"]},
        ]
    }
    conversion = convert(results)
    assert conversion.hits == []
    assert [(m.name, m.exception) for m in conversion.errors] == [("Broken", "boom")]
    assert [m.name for m in conversion.misses if not m.exception] == ["Quiet"]


def test_convert_maps_network_fields():
    config = {
        "family": ["fam_a", "fam_b"],
        "campaign_id": ["camp1"],
        "http": [
            {
                "uri": "https://decoy.example.org/",
                "hostname": "decoy.example.org",
                "usage": "decoy",
            },
            {
                "uri": "http://[2001:db8::1]/x",
                "hostname": "2001:db8::1",
                "user_agent": "UA/1.0",
            },
        ],
        "smtp": [
            {
                "hostname": "mail.example.net",
                "port": 587,
                "mail_to": ["loot@example.net"],
            }
        ],
        "dns": [{"ip": "8.8.8.8", "port": 53}],
        "udp": [{"server_domain": "not a host", "server_port": 70000}],
        "cryptocurrency": [
            {"coin": "BTC", "address": "bc1qexample", "usage": "ransomware"}
        ],
        "binaries": [{"datatype": "config", "data": b"{}"}, {"data": b"MZ"}],
    }
    conversion = convert({"MWCP": [{"id": "mwcp.Multi", "config": config}]})
    found = {(i.kind, i.value) for i in conversion.indicators}
    assert ("network.url", "https://decoy.example.org/") not in found
    assert ("network.domain", "decoy.example.org") not in found
    assert {
        ("attribution.family", "fam_a"),
        ("attribution.family", "fam_b"),
        ("attribution.campaign", "camp1"),
        ("network.url", "http://[2001:db8::1]/x"),
        ("network.ipv6", "2001:db8::1"),
        ("network.user_agent", "UA/1.0"),
        ("network.domain", "mail.example.net"),
        ("network.port", "587"),
        ("network.email", "loot@example.net"),
        ("network.ipv4", "8.8.8.8"),
        ("network.port", "53"),
        ("crypto.wallet", "bc1qexample"),
    } <= found
    assert not any(v in ("not a host", "70000") for _, v in found)
    assert [(a.datatype, a.relation) for a in conversion.artifacts] == [
        ("config", "extracted"),
        ("other", "extracted"),
    ]
    # The decoy connection is still shown.
    assert len(conversion.hits[0].network["http"]) == 2


def test_convert_deduplicates_across_parsers():
    config = {
        "family": "dup",
        "mutex": ["m"],
        "binaries": [{"datatype": "payload", "data": b"same"}],
    }
    conversion = convert(
        {"MACO": [{"id": "a.One", "config": config}, {"id": "b.Two", "config": config}]}
    )
    assert len(conversion.hits) == 2
    assert conversion.families == ["dup"]
    assert conversion.indicators == [
        Ioc("attribution.family", "dup", "One: family"),
        Ioc("host.mutex", "m", "One: mutex"),
    ]
    assert len(conversion.artifacts) == 1


def test_parser_dirs_from_env(tmp_path):
    import os

    assert parser_dirs_from_env({}) == []
    assert parser_dirs_from_env({PARSER_DIRS_ENV: f"/a{os.pathsep}{os.pathsep}/b"}) == [
        "/a",
        "/b",
    ]
    assert skip_install_from_env({"MALBOX_CX_SKIP_INSTALL": "1"}) is True
    assert skip_install_from_env({}) is False


def test_load_errors(tmp_path):
    with pytest.raises(ParserLoadError, match=PARSER_DIRS_ENV):
        load_extractor([])
    empty = tmp_path / "empty"
    empty.mkdir()
    with pytest.raises(ParserLoadError, match="empty"):
        load_extractor([str(empty), str(tmp_path / "missing")])
    no_parsers = tmp_path / "no_parsers"
    no_parsers.mkdir()
    (no_parsers / "readme.txt").write_text("not a parser")
    with pytest.raises(ParserLoadError):
        load_extractor([str(no_parsers)])


def test_load_skips_bad_directory(tmp_path):
    parsers = tmp_path / "cx_parsers"
    shutil.copytree(FIXTURE_PARSERS, parsers)
    extractor, problems = load_extractor([str(parsers), str(tmp_path / "missing")])
    assert list(extractor.parsers) == [PARSER_ID]
    assert problems == [f"{tmp_path / 'missing'}: not a directory"]


def test_build_report_with_sdk(marker_conversion):
    malbox = pytest.importorskip("malbox_plugin_sdk", exc_type=ImportError)
    main = importlib.import_module("main")
    _, conversion = marker_conversion
    result = main.build_report(conversion, {conversion.artifacts[0].sha256}, 1).build()
    assert isinstance(result, malbox.PluginResult)


class FakeResults:
    def __init__(self, malbox, limit):
        self.malbox = malbox
        self.limit = limit
        self.artifacts = []
        self.results = []

    def push_artifact(self, name, data=None, relation="extracted"):
        if len(self.artifacts) >= self.limit:
            raise self.malbox.ArtifactLimitError("artifact limit reached")
        self.artifacts.append((name, data, relation))

    def push(self, result):
        self.results.append(result)


class FakeTask:
    def __init__(self, sample_path):
        self.sample_path = sample_path


class FakeContext:
    def __init__(self, malbox, sample_path, limit=10):
        self._task = FakeTask(sample_path)
        self._results = FakeResults(malbox, limit)
        self.warnings = []

    def task(self):
        return self._task

    def results(self):
        return self._results

    def progress(self, pct, message):
        pass

    def warn(self, message):
        self.warnings.append(message)


def test_analyze_artifact_pushes_report_and_artifacts(cx, tmp_path):
    malbox = pytest.importorskip("malbox_plugin_sdk", exc_type=ImportError)
    main = importlib.import_module("main")
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"MALBOX_CX_MARKER")
    plugin = main.ConfigExtractorPlugin()
    assert not plugin.health_check().is_ready
    plugin.cx = cx
    assert plugin.health_check().is_ready

    ctx = FakeContext(malbox, sample)
    plugin.analyze_artifact(ctx)
    [(name, data, relation)] = ctx.results().artifacts
    assert (data, relation) == (b"MZ-payload", "unpacked")
    assert name.startswith("MarkerFamily_payload_")
    [report] = ctx.results().results
    assert isinstance(report, malbox.PluginResult)
    assert ctx.warnings == []


def test_push_artifacts_stops_at_limit(tmp_path):
    malbox = pytest.importorskip("malbox_plugin_sdk", exc_type=ImportError)
    main = importlib.import_module("main")
    binaries = [{"datatype": "payload", "data": bytes([i])} for i in range(3)]
    conversion = convert(
        {"MACO": [{"id": "m.Many", "config": {"family": "f", "binaries": binaries}}]}
    )
    ctx = FakeContext(malbox, tmp_path / "unused", limit=1)
    pushed = main.push_artifacts(ctx, conversion.artifacts)
    assert pushed == {conversion.artifacts[0].sha256}
    assert len(ctx.results().artifacts) == 1


def test_unloaded_plugin_fails_task_with_reason(tmp_path, monkeypatch):
    malbox = pytest.importorskip("malbox_plugin_sdk", exc_type=ImportError)
    main = importlib.import_module("main")
    monkeypatch.delenv(PARSER_DIRS_ENV, raising=False)
    plugin = main.ConfigExtractorPlugin()
    plugin.on_start({})
    status = plugin.health_check()
    assert not status.is_ready
    assert PARSER_DIRS_ENV in status.reason
    with pytest.raises(malbox.TaskError, match=PARSER_DIRS_ENV):
        plugin.analyze_artifact(FakeContext(malbox, tmp_path / "unused"))
