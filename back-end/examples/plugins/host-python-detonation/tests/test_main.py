import importlib
from collections import deque

import pytest

malbox = pytest.importorskip("malbox_plugin_sdk", exc_type=ImportError)
main = importlib.import_module("main")

SHA = "ab" * 32


class FakeResults:
    def __init__(self):
        self.pushed = []

    def push(self, result):
        self.pushed.append(result)


class FakeContext:
    def __init__(self):
        self.notes = []
        self._results = FakeResults()

    def note(self, text):
        self.notes.append(text)

    def results(self):
        return self._results


class FakeDetonation:
    """Serves queued events; ``wait`` returns ``None`` once they run out, like
    a window that ends. ``exec`` answers with ``responder(argv)``."""

    def __init__(
        self, events, image="C:\\Users\\malbox\\sample.exe", pid=4242, responder=None
    ):
        self.events = deque(events)
        self.image = image
        self.pid = pid
        self.responder = responder or (lambda argv: malbox.ExecOutput(0, "", "", False))
        self.waits = []
        self.execs = []

    def plan(self):
        return {"package": "exe", "spec": {"argv": [self.image, "/quiet"]}}

    def launch(self):
        return malbox.SampleProcess(self.pid, self.image, False)

    def remaining(self):
        return 300.0

    def wait(self, timeout=0.0, kinds=None):
        self.waits.append((timeout, kinds))
        return self.events.popleft() if self.events else None

    def exec(self, argv, timeout=60.0):
        self.execs.append(argv)
        return self.responder(argv)


def dropped(path, source="guest-watcher"):
    return malbox.Event.custom(main.FILE_DROPPED, source, {"path": path})


def test_decide_root_exit_only():
    assert main.decide(malbox.Event.process_exited(7, 3), 7) == main.Exited(3)
    assert main.decide(malbox.Event.process_exited(8, 0), 7) is None
    # No pid from the process creator: the exit is the root's.
    assert main.decide(malbox.Event.process_exited(8, None), 0) == main.Exited(None)


def test_decide_custom_events():
    assert main.decide(dropped("C:\\a.dll"), 7) == main.HashFile("C:\\a.dll")
    assert (
        main.decide(malbox.Event.custom(main.FILE_DROPPED, "w", {"path": ""}), 7)
        is None
    )
    assert (
        main.decide(malbox.Event.custom(main.FILE_DROPPED, "w", "C:\\a.dll"), 7) is None
    )
    assert main.decide(
        malbox.Event.custom(main.ANALYSIS_FINISHED, "ui", None), 7
    ) == main.Finish("ui")
    # Our own events never steer the run.
    assert main.decide(dropped("C:\\a.dll", source=main.PLUGIN_NAME), 7) is None
    assert main.decide(malbox.Event.custom("other", "w", {}), 7) is None


def test_decide_stopped():
    assert main.decide(malbox.Event.detonation_stopped("canceled"), 7) == main.Stopped(
        "canceled"
    )


def test_guest_commands_follow_the_sample_os():
    assert main.is_windows("C:\\x\\sample.exe")
    assert main.is_windows("sample.exe")
    assert not main.is_windows("/tmp/sample")
    assert main.hash_command("/tmp/a", False) == ["sha256sum", "/tmp/a"]
    assert main.process_list_command(True) == ["tasklist", "/v"]


def test_parse_sha256():
    certutil = f"SHA256 hash of C:\\a.dll:\r\n{SHA.upper()}\r\nCertUtil: -hashfile command completed successfully.\r\n"
    assert main.parse_sha256(certutil) == SHA
    assert main.parse_sha256(f"{SHA}  /tmp/a\n") == SHA
    assert main.parse_sha256("no such file") is None


def test_run_until_root_exits_hashes_drops_and_lists_processes():
    def responder(argv):
        if argv[0] == "certutil":
            return malbox.ExecOutput(
                0, f"SHA256 hash of {argv[2]}:\r\n{SHA}\r\n", "", False
            )
        return malbox.ExecOutput(0, "Image Name   PID\nsample.exe  4242\n", "", False)

    det = FakeDetonation(
        [
            dropped("C:\\Temp\\a.dll"),
            malbox.Event.process_exited(1, 0),  # a child, not the root
            malbox.Event.process_exited(4242, 5),
            dropped("C:\\Temp\\late.dll"),  # after the exit: never seen
        ],
        responder=responder,
    )
    ctx = FakeContext()

    r = main.run(ctx, det)

    assert (r.ended_by, r.exit_code, r.pid) == ("exit", 5, 4242)
    assert r.dropped == [{"path": "C:\\Temp\\a.dll", "sha256": SHA, "status": "hashed"}]
    assert det.execs[-1] == ["tasklist", "/v"]
    assert "sample.exe  4242" in r.processes
    assert all(kinds == main.WAIT_KINDS for _, kinds in det.waits)
    assert all(timeout <= main.MAX_WINDOW for timeout, _ in det.waits)
    assert ctx.notes[0] == "launching exe"
    assert "sample exited with code 5" in ctx.notes


def test_window_end_still_collects():
    det = FakeDetonation([], image="/tmp/sample", pid=9)
    ctx = FakeContext()
    r = main.run(ctx, det)
    assert r.ended_by == "window"
    assert det.execs == [["ps", "-eo", "pid,ppid,user,args"]]
    assert any("window" in n for n in ctx.notes)


def test_peer_finish_ends_early():
    det = FakeDetonation(
        [malbox.Event.custom(main.ANALYSIS_FINISHED, "ui-clicker", None)]
    )
    r = main.run(FakeContext(), det)
    assert (r.ended_by, r.finished_by) == ("finish", "ui-clicker")
    assert "ui-clicker" in main.summary(r)


def test_stopped_detonation_skips_guest_requests():
    det = FakeDetonation([malbox.Event.detonation_stopped("canceled")])
    r = main.run(FakeContext(), det)
    assert (r.ended_by, r.stop_reason) == ("stopped", "canceled")
    assert det.execs == []
    assert r.processes is None


def test_failed_and_timed_out_hashes():
    def responder(argv):
        if argv[0] == "sha256sum":
            if argv[1] == "/slow":
                return malbox.ExecOutput(None, "", "", False)
            return malbox.ExecOutput(
                1, "", "sha256sum: /gone: No such file or directory\n", False
            )
        return malbox.ExecOutput(0, "", "", False)

    det = FakeDetonation(
        [dropped("/gone"), dropped("/slow")], image="/tmp/s", responder=responder
    )
    r = main.run(FakeContext(), det)
    assert r.dropped == [
        {
            "path": "/gone",
            "sha256": None,
            "status": "sha256sum: /gone: No such file or directory",
        },
        {"path": "/slow", "sha256": None, "status": "timed out"},
    ]


def test_hashing_is_capped():
    det = FakeDetonation([dropped(f"C:\\d{i}") for i in range(main.MAX_HASHED + 5)])
    r = main.run(FakeContext(), det)
    assert len(r.dropped) == main.MAX_HASHED
    assert len(det.execs) == main.MAX_HASHED + 1  # hashes + the process list


def test_on_event_records_custom_events_and_run_detonation_reports():
    plugin = main.DetonationRunner()
    ctx = FakeContext()
    plugin.on_event(ctx, malbox.Event.custom("stale", "w", 1))
    plugin.on_event(ctx, malbox.Event.detonation_started())
    plugin.on_event(ctx, malbox.Event.sample_created(4242, "C:\\s.exe", True))
    plugin.on_event(
        ctx, malbox.Event.custom("window.opened", "ui-clicker", {"title": "Setup"})
    )
    plugin.on_event(ctx, malbox.Event.custom("mine", main.PLUGIN_NAME, None))

    assert plugin.custom_events() == [
        {"name": "window.opened", "source": "ui-clicker", "data": '{"title": "Setup"}'}
    ]
    assert ctx.notes == [
        "w reported stale",
        "sample C:\\s.exe created as pid 4242",
        "ui-clicker reported window.opened",
    ]

    plugin.run_detonation(ctx, FakeDetonation([malbox.Event.process_exited(4242, 0)]))
    [report] = ctx.results().pushed
    assert report.name == "report"


def test_report_builds_for_every_ending():
    base = {"package": "exe", "argv": ["s.exe"], "pid": 1, "observed": 2.0}
    runs = [
        main.Run(
            **base,
            ended_by="exit",
            exit_code=0,
            processes="x",
            dropped=[{"path": "a", "sha256": SHA, "status": "hashed"}],
        ),
        main.Run(**base, ended_by="stopped", stop_reason="timeout"),
        main.Run(**base),
    ]
    for r in runs:
        assert (
            main.build_report(r, [{"name": "n", "source": "s", "data": "1"}])
            .build()
            .name
            == "report"
        )
    assert "window" in main.summary(runs[2])
