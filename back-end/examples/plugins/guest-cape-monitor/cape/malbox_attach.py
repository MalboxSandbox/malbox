# Malbox attach package for CAPE's Windows analyzer.
#
# Shipped by the guest-cape-monitor plugin into analyzer/modules/packages/.
# Malbox's process creator starts the sample suspended; this package does not
# start anything. It asks the plugin's status shim (127.0.0.1:<malbox_port>)
# which process to attach to, injects capemon into it with thread id 0 and
# reports the outcome back. Every request carries the malbox_token option.
#
# Protocol (all endpoints check the X-Malbox-Token header):
#   POST /malbox/armed                 auxiliary modules are running
#   GET  /malbox/next                  long poll: 200 {"pid": N}, 204 (poll
#                                      again) or 410 (the detonation stopped)
#   POST /malbox/injected              {"pid": N, "ok": bool, "detail": str}

import json
import logging
import threading
import time
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from lib.api.process import Process
from lib.common.abstracts import Package

log = logging.getLogger(__name__)

# The shim answers /malbox/next within 30 s; leave room for the response.
POLL_TIMEOUT = 40
RETRY_DELAY = 1


class Malbox_attach(Package):
    """Attach capemon to processes Malbox created."""

    summary = "Injects capemon into a process another Malbox process creator started."
    description = """\
    Waits for the guest-cape-monitor plugin to name a process id, injects the
    monitor into it (thread id 0) and reports the result. The sample is not
    moved or started by the analyzer."""
    option_names = ("malbox_port", "malbox_token")

    def __init__(self, options=None, config=None):
        super().__init__(options, config)
        self.base = "http://127.0.0.1:%s" % self.options.get("malbox_port", "8000")
        self.token = self.options.get("malbox_token", "")

    def move_curdir(self, filepath):
        # Malbox owns the sample file; the analyzer must not move it.
        return filepath

    def _request(self, method, path, payload=None, timeout=10):
        data = None
        headers = {"X-Malbox-Token": self.token}
        if payload is not None:
            data = json.dumps(payload).encode()
            headers["Content-Type"] = "application/json"
        elif method == "POST":
            data = b""
        req = Request(self.base + path, data=data, headers=headers, method=method)
        with urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read()

    def _next_pid(self):
        """The next pid to attach to, or None once the detonation stopped."""
        while True:
            try:
                status, body = self._request("GET", "/malbox/next", timeout=POLL_TIMEOUT)
            except HTTPError as e:
                if e.code == 410:
                    return None
                log.warning("malbox_attach: /malbox/next failed: %s", e)
                time.sleep(RETRY_DELAY)
                continue
            except (URLError, OSError) as e:
                log.warning("malbox_attach: /malbox/next failed: %s", e)
                time.sleep(RETRY_DELAY)
                continue
            if status == 200:
                return int(json.loads(body)["pid"])

    def _inject(self, pid, interest):
        ok, detail = False, ""
        try:
            proc = Process(options=self.options, config=self.config, pid=pid)
            ok = bool(proc.inject(interest=interest))
            if not ok:
                detail = "loader did not inject (see analysis.log)"
        except Exception as e:  # report every failure to the plugin
            detail = "%s: %s" % (type(e).__name__, e)
        log.info("malbox_attach: injection into pid %d: ok=%s %s", pid, ok, detail)
        try:
            self._request("POST", "/malbox/injected", {"pid": pid, "ok": ok, "detail": detail})
        except (HTTPError, URLError, OSError) as e:
            log.error("malbox_attach: cannot report the injection into pid %d: %s", pid, e)
        return ok

    def _follow(self, interest):
        # Later SampleCreated events of the same detonation are injected the
        # same way until the plugin closes the queue.
        while (pid := self._next_pid()) is not None:
            self._inject(pid, interest)

    def start(self, path):
        # The analyzer's own target is %TEMP%\<file_name>; the sample stays
        # where Malbox put it, which is analysis.conf's target.
        interest = getattr(self.config, "target", None) or path
        self._request("POST", "/malbox/armed")
        pid = self._next_pid()
        if pid is None:
            log.info("malbox_attach: the detonation stopped before a process was created")
            return []
        self._inject(pid, interest)
        threading.Thread(target=self._follow, args=(interest,), daemon=True).start()
        return [pid]

    def check(self):
        return True
