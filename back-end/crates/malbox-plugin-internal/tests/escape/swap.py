"""Plugin-socket symlink swap, run by malbox-restricted-test-plugin.

`swap.py server TARGET` is the plugin's server: it listens on its
ready socket, waits for the daemon to unlink /run/malbox/plugin.sock (which
it does right after accepting the plugin's connection), then puts a symlink
to TARGET at that path, atomically replacing the socket if it is still
there. The outcome goes to /tmp/swap-status.json.

`swap.py task` prints that outcome as a malbox report once it exists.
"""

import json
import os
import socket
import sys
import time

PLUGIN_SOCKET = "/run/malbox/plugin.sock"
READY = "/tmp/swap-ready.sock"
STATUS = "/tmp/swap-status.json"


def server(target):
    ready = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    ready.bind(READY)
    ready.listen(8)
    deadline = time.monotonic() + 30
    while os.path.lexists(PLUGIN_SOCKET) and time.monotonic() < deadline:
        time.sleep(0.05)
    status = {"unlinked_before_swap": not os.path.lexists(PLUGIN_SOCKET)}
    try:
        staged = PLUGIN_SOCKET + ".swap"
        os.symlink(target, staged)
        os.replace(staged, PLUGIN_SOCKET)
        status["swapped"] = True
    except OSError as e:
        status["swapped"] = False
        status["error"] = str(e)
    with open(STATUS + ".tmp", "w") as f:
        json.dump(status, f)
    os.replace(STATUS + ".tmp", STATUS)
    while True:
        time.sleep(3600)


def task():
    deadline = time.monotonic() + 30
    while not os.path.exists(STATUS):
        if time.monotonic() > deadline:
            sys.exit("swap status never written")
        time.sleep(0.05)
    with open(STATUS) as f:
        status = json.load(f)
    print(json.dumps({"summary": "swap attempted", "raw": status}))


if __name__ == "__main__":
    if sys.argv[1] == "server":
        server(sys.argv[2])
    else:
        task()
