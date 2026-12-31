import malbox_plugin_sdk as malbox
import pytest


def test_health_status_healthy():
    status = malbox.HealthStatus.Healthy()
    assert status.is_ready is True
    assert status.reason == ""


def test_health_status_degraded():
    status = malbox.HealthStatus.Degraded("low memory")
    assert status.is_ready is False
    assert status.reason == "low memory"


def test_health_status_unhealthy():
    status = malbox.HealthStatus.Unhealthy("crashed")
    assert status.is_ready is False
    assert status.reason == "crashed"


def test_event_creation():
    event = malbox.Event.task_created(42)
    assert event.kind == "TaskCreated"
    assert event.id == 42


def test_event_no_id():
    event = malbox.Event.config_reloaded()
    assert event.kind == "ConfigReloaded"
    assert event.id is None


def test_event_all_variants():
    assert malbox.Event.task_starting(1).kind == "TaskStarting"
    assert malbox.Event.task_completed(2).kind == "TaskCompleted"
    assert malbox.Event.task_failed(3).kind == "TaskFailed"
    assert malbox.Event.task_canceled(4).kind == "TaskCanceled"
    assert malbox.Event.plugin_started(5).kind == "PluginStarted"
    assert malbox.Event.plugin_stopped(6).kind == "PluginStopped"
    assert malbox.Event.config_reloaded().kind == "ConfigReloaded"
    assert malbox.Event.detonation_started().kind == "DetonationStarted"
    assert malbox.Event.sample_created(7, "a.exe", False).kind == "SampleCreated"
    assert malbox.Event.process_exited(7).kind == "ProcessExited"
    assert malbox.Event.reboot("begin").kind == "Reboot"
    assert malbox.Event.detonation_stopped("timeout").kind == "DetonationStopped"
    assert malbox.Event.custom("x", "p", None).kind == "Custom"


def test_detonation_events_expose_payload():
    created = malbox.Event.sample_created(7, "a.exe", True)
    assert created.sample.pid == 7
    assert (created.sample.image, created.sample.suspended) == ("a.exe", True)
    assert created.id is None

    exited = malbox.Event.process_exited(7, 3)
    assert (exited.pid, exited.exit_code) == (7, 3)
    assert malbox.Event.process_exited(7).exit_code is None

    assert malbox.Event.reboot("done").phase == "done"
    assert malbox.Event.detonation_stopped("rule").reason == "rule"

    custom = malbox.Event.custom("x", "p", {"a": 1})
    assert (custom.name, custom.source) == ("x", "p")
    assert custom.data == {"a": 1}
    assert created.data is None


def test_event_reboot_rejects_unknown_phase():
    with pytest.raises(ValueError, match="unknown reboot phase"):
        malbox.Event.reboot("later")


def test_plugin_result_json():
    result = malbox.PluginResult.json("test", {"key": "value"})
    assert result.name == "test"


def test_plugin_result_bytes():
    result = malbox.PluginResult.bytes("data", b"\x00\x01\x02")
    assert result.name == "data"


def test_plugin_result_file():
    result = malbox.PluginResult.file("capture", "/tmp/test.bin")
    assert result.name == "capture"


def test_indicator():
    ind = malbox.Indicator("network.ipv4", "1.2.3.4", context="C2 callback")
    assert ind.kind == "network.ipv4"
    assert ind.value == "1.2.3.4"
    assert ind.context == "C2 callback"
    assert ind.first_seen is None


def test_indicator_minimal():
    ind = malbox.Indicator("hash.sha256", "abc123")
    assert ind.kind == "hash.sha256"
    assert ind.value == "abc123"
    assert ind.context is None


def test_indicator_rejects_unknown_kind():
    import pytest

    with pytest.raises(ValueError):
        malbox.Indicator("ip", "1.2.3.4")


def test_ttp():
    ttp = malbox.Ttp("T1059.001", "PowerShell", evidence="obfuscated script")
    assert ttp.id == "T1059.001"
    assert ttp.name == "PowerShell"
    assert ttp.evidence == "obfuscated script"


def test_artifact_ref():
    art = malbox.ArtifactRef("strings", "json", description="extracted strings")
    assert art.result_name == "strings"
    assert art.kind == "json"
    assert art.description == "extracted strings"


def test_kv_pair():
    pair = malbox.KvPair("size", "1024", mono=True)
    assert pair.key == "size"
    assert pair.value == "1024"
    assert pair.mono is True


def test_kv_pair_default():
    pair = malbox.KvPair("name", "test")
    assert pair.mono is False


def test_column():
    col = malbox.Column("name", "Name", "string")
    assert col.key == "name"
    assert col.label == "Name"


def test_block_markdown():
    block = malbox.Block.markdown("hello world")
    assert block is not None


def test_block_callout():
    block = malbox.Block.callout("warn", "careful!")
    assert block is not None


def test_block_callout_invalid():
    import pytest
    with pytest.raises(ValueError):
        malbox.Block.callout("invalid", "text")


def test_block_table():
    cols = [malbox.Column("k", "Key"), malbox.Column("v", "Value")]
    rows = [{"k": "a", "v": "1"}, {"k": "b", "v": "2"}]
    block = malbox.Block.table(cols, rows, sortable=True)
    assert block is not None


def test_block_code():
    block = malbox.Block.code("python", "print('hello')")
    assert block is not None


def test_block_divider():
    block = malbox.Block.divider()
    assert block is not None


def test_classification_enum():
    assert malbox.Classification.Clean != malbox.Classification.Malicious
    assert malbox.Classification.Suspicious != malbox.Classification.Unknown


def test_confidence_enum():
    assert malbox.Confidence.Low != malbox.Confidence.High


def test_report_builder():
    report = malbox.ReportBuilder("test-plugin", "0.1.0")
    report.display_name("Test Plugin")
    report.summary("A test summary")
    report.verdict(malbox.Classification.Malicious, score=85, confidence=malbox.Confidence.High)
    report.indicator(malbox.Indicator("hash.sha256", "abc123"))
    report.ttp(malbox.Ttp("T1059", "Scripting"))
    report.artifact(malbox.ArtifactRef("strings", "json"))
    report.section("overview", "Overview", [malbox.Block.markdown("test content")])
    result = report.build()
    assert result.name is not None


def test_report_builder_minimal():
    report = malbox.ReportBuilder("minimal", "1.0.0")
    result = report.build()
    assert result is not None


def test_graph_types():
    node = malbox.GraphNode("n1", "Node 1")
    assert node.id == "n1"
    assert node.label == "Node 1"

    edge = malbox.GraphEdge("n1", "n2", label="connects")
    assert edge.from_node == "n1"
    assert edge.to_node == "n2"
    assert edge.label == "connects"


def test_timeline_event():
    ev = malbox.TimelineEvent("2024-01-01T00:00:00Z", "Started")
    assert ev.ts == "2024-01-01T00:00:00Z"
    assert ev.label == "Started"
    assert ev.severity is None


def test_tree_node():
    child = malbox.TreeNode("child")
    parent = malbox.TreeNode("parent", children=[child])
    assert parent.label == "parent"


def test_push_artifact_requires_one_source():
    import pytest

    with pytest.raises(ValueError, match="exactly one of data or path is required"):
        malbox._validate_artifact_args(None, None, "extracted")
    with pytest.raises(ValueError, match="exactly one of data or path is required"):
        malbox._validate_artifact_args(b"x", "/tmp/x", "extracted")
    with pytest.raises(ValueError, match="unknown artifact relation: root"):
        malbox._validate_artifact_args(b"x", None, "root")
    malbox._validate_artifact_args(b"x", None, "dropped")
    assert issubclass(malbox.ArtifactLimitError, RuntimeError)


def test_block_callout_note():
    assert malbox.Block.callout("note", "yara rules failed to load") is not None


def test_block_tree_styles():
    nodes = [malbox.TreeNode("root", children=[malbox.TreeNode("leaf")])]
    assert malbox.Block.tree(nodes) is not None
    assert malbox.Block.tree(nodes, style="process") is not None
    assert malbox.Block.tree(nodes, style="plain") is not None


def test_block_tree_invalid_style():
    import pytest
    with pytest.raises(ValueError):
        malbox.Block.tree([], style="radial")


def test_report_source():
    src = malbox.ReportSource(
        "capa",
        display_name="capa",
        version="7.0",
        verdict=malbox.Classification.Suspicious,
        score=60,
    )
    assert src.id == "capa"
    assert src.display_name == "capa"
    assert src.failed is False
    assert malbox.ReportSource("floss", failed=True).failed is True


def test_report_builder_sources_and_section_options():
    report = malbox.ReportBuilder("bundle", "1.0.0")
    report.source(malbox.ReportSource("capa", verdict=malbox.Classification.Malicious))
    report.section(
        "capa-rules",
        "Matched rules",
        [malbox.Block.markdown("x")],
        source="capa",
        collapsed=True,
    )
    assert report.build() is not None


def test_report_view():
    view = malbox.ReportView("network", "Network", icon="globe")
    assert view.id == "network"
    assert view.title == "Network"
    assert view.icon == "globe"
    assert malbox.ReportView("files", "Files").icon is None


def test_section_nested_children():
    leaf = malbox.Section("dns-queries", "Queries", [malbox.Block.markdown("q")], collapsed=True)
    mid = malbox.Section("dns-a", "A records", [], children=[leaf])
    assert mid.id == "dns-a"
    assert mid.title == "A records"
    assert mid.collapsed is False
    assert [c.id for c in mid.children] == ["dns-queries"]
    assert mid.children[0].collapsed is True
    assert malbox.Section("x", "X", []).children == []


def test_report_builder_views_and_nested_sections():
    report = malbox.ReportBuilder("net", "1.0.0")
    report.view(malbox.ReportView("network", "Network", icon="globe"))
    leaf = malbox.Section("dns-queries", "Queries", [malbox.Block.markdown("q")])
    report.section(
        "dns",
        "DNS",
        [malbox.Block.markdown("x")],
        view="network",
        topic="network",
        children=[malbox.Section("dns-a", "A records", [], children=[leaf])],
    )
    assert report.build() is not None


def test_gap():
    import pytest

    gap = malbox.Gap("event_limit", "4 events were not evaluated", count=4, setting="max_events")
    assert (gap.code, gap.message, gap.count) == ("event_limit", "4 events were not evaluated", 4)
    assert (gap.setting, gap.source, gap.section) == ("max_events", None, None)
    assert malbox.ReportBuilder("p", "1").gap(gap).build() is not None
    with pytest.raises(ValueError, match="unknown gap code 'nope'"):
        malbox.Gap("nope", "x")
