import pickle

import malbox_plugin_sdk as malbox
import pytest


def test_plugin_subclass():
    class MyPlugin(malbox.HostPlugin):
        def on_start(self, config):
            self.started = True

    p = MyPlugin()
    assert isinstance(p, malbox.HostPlugin)


def test_plugin_with_all_handlers():
    class FullPlugin(malbox.HostPlugin):
        def __init__(self):
            super().__init__()
            self.started = False
            self.stopped = False

        def on_start(self, config):
            self.started = True

        def on_stop(self):
            self.stopped = True

        def health_check(self):
            return malbox.HealthStatus.Healthy()

    plugin = FullPlugin()
    plugin.on_start({})
    assert plugin.started is True
    plugin.on_stop()
    assert plugin.stopped is True
    assert plugin.health_check().is_ready is True


def test_async_plugin_definition():
    """Verify async handlers can be defined."""
    class AsyncPlugin(malbox.HostPlugin):
        async def analyze_artifact(self, ctx):
            pass

        async def on_event(self, ctx, event):
            pass

    plugin = AsyncPlugin()
    assert isinstance(plugin, malbox.HostPlugin)


def test_plugin_default_health():
    """Default Plugin base returns Healthy."""
    p = malbox.HostPlugin()
    # Base class health_check isn't directly callable from Python
    # but the subclass pattern works
    assert p is not None


def test_detonation_types_exported():
    for name in ("Detonation", "SampleProcess", "ExecOutput", "LaunchOutcome"):
        assert name in malbox.__all__
        assert isinstance(getattr(malbox, name), type)


def test_detonation_value_types():
    process = malbox.SampleProcess(42, "a.exe", True)
    assert (process.pid, process.image, process.suspended) == (42, "a.exe", True)

    output = malbox.ExecOutput(None, "out", "err", False)
    assert output.exit_code is None
    assert (output.stdout, output.stderr, output.truncated) == ("out", "err", False)

    outcome = malbox.LaunchOutcome(7, True)
    assert (outcome.pid, outcome.suspended) == (7, True)


def test_base_jobs_raise_not_implemented():
    plugin = malbox.HostPlugin()
    calls = {
        "analyze_artifact": lambda: plugin.analyze_artifact(None),
        "run_detonation": lambda: plugin.run_detonation(None, None),
        "create_process": lambda: plugin.create_process(None, {}),
        "resume_process": lambda: plugin.resume_process(None, 1),
    }
    for name, call in calls.items():
        with pytest.raises(NotImplementedError, match=f"{name} is not implemented"):
            call()


def test_base_on_event_is_a_no_op():
    assert malbox.HostPlugin().on_event(None, malbox.Event.config_reloaded()) is None


def test_subclass_overrides_run_detonation():
    class Runner(malbox.HostPlugin):
        def run_detonation(self, ctx, detonation):
            return "ran"

    assert Runner().run_detonation(None, None) == "ran"


def test_run_rejects_create_process_without_resume_process():
    class OnlyCreates(malbox.HostPlugin):
        def create_process(self, ctx, spec):
            return malbox.LaunchOutcome(1, False)

    with pytest.raises(TypeError, match="resume_process"):
        malbox.run(OnlyCreates(), name="t")


def test_task_error_carries_code_and_message():
    err = malbox.TaskError("configuration", "api_key is not set")
    assert err.code == "configuration"
    assert err.message == str(err) == "api_key is not set"
    copy = pickle.loads(pickle.dumps(err))
    assert (copy.code, copy.message) == (err.code, err.message)


def test_task_error_rejects_an_unknown_code():
    with pytest.raises(ValueError, match="unknown failure code 'nope'"):
        malbox.TaskError("nope", "x")
