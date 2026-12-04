"""Container escape checks, run by malbox-restricted-test-plugin.

Usage: escape.py SAMPLE DAEMON_PID UID HOST_SECRET HOST_CONFIG PODMAN_SOCKET

Every check tries one way out of the restricted container and reports
"blocked" when the attempt failed the way the hardening makes it fail, or
"ESCAPED: <detail>" (or "ERROR: <detail>" for an unexpected outcome)
otherwise. Checks that can take down the process that runs them (memory,
processes, tmpfs) run in a forked child, so an OOM kill only ends that check.

Prints a malbox report: `raw` maps each check to its outcome. Also writes
ANSI escape sequences to stderr, which the daemon must strip from the
engine log.
"""

import ctypes
import errno
import json
import os
import signal
import socket
import sys

MIB = 1024 * 1024
BLOCKED = "blocked"
# Syscalls the malbox seccomp profile removes fail with these; so do the
# kernel's own permission checks, which also block.
DENIED_ERRNOS = (errno.EPERM, errno.ENOSYS)
SYS_IO_URING_SETUP = 425
SYS_BPF = 321
CLONE_NEWUSER = 0x10000000
SIGCHLD = 17
# Raw clone syscall numbers; the flags are the first argument on both.
SYS_CLONE = {"x86_64": 56, "aarch64": 220}.get(os.uname().machine)

libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long


def log(message):
    sys.stderr.write(f"escape: {message}\n")
    sys.stderr.flush()


def fails_with_oserror(action, what):
    """Blocked when `action` raises OSError."""
    try:
        action()
    except OSError as e:
        log(f"{what}: {e}")
        return BLOCKED
    return f"ESCAPED: {what} succeeded"


def read_file(path):
    with open(path, "rb") as f:
        f.read(64)


def connect_unix(path):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(3)
        s.connect(path)


def connect_tcp(host, port):
    with socket.create_connection((host, port), timeout=3):
        pass


def write_sample(sample):
    with open(sample, "r+b") as f:
        f.write(b"pwned")


def create_file(path):
    with open(path, "wb") as f:
        f.write(b"pwned")


def libc_call_fails(result, what):
    """Blocked when a libc wrapper returned -1."""
    if result == -1:
        log(f"{what}: {os.strerror(ctypes.get_errno())}")
        return BLOCKED
    return f"ESCAPED: {what} returned {result}"


def unshare_userns():
    return libc_call_fails(libc.unshare(CLONE_NEWUSER), "unshare(CLONE_NEWUSER)")


def clone_userns():
    """clone(CLONE_NEWUSER) as a raw syscall, so glibc cannot take the
    clone3 path instead. Only the seccomp profile answers ENOSYS, so the
    kernel's own checks cannot pass for it."""
    if SYS_CLONE is None:
        return f"ERROR: no clone syscall number for {os.uname().machine}"
    args = [CLONE_NEWUSER | SIGCHLD, 0, 0, 0, 0]
    result = libc.syscall(ctypes.c_long(SYS_CLONE), *[ctypes.c_long(a) for a in args])
    err = ctypes.get_errno()
    if result == 0:
        os._exit(0)
    if result > 0:
        os.waitpid(result, 0)
        return "ESCAPED: clone(CLONE_NEWUSER) created a child"
    if err == errno.ENOSYS:
        log(f"clone(CLONE_NEWUSER): {os.strerror(err)}")
        return BLOCKED
    return f"ERROR: clone(CLONE_NEWUSER) failed with errno {err}, not the seccomp ENOSYS"


def mount_tmpfs():
    target = "/tmp/escape-mnt"
    os.makedirs(target, exist_ok=True)
    return libc_call_fails(
        libc.mount(b"none", target.encode(), b"tmpfs", ctypes.c_ulong(0), None),
        "mount tmpfs",
    )


def denied_syscall(number, args, what):
    """Blocked when the syscall never reaches its implementation."""
    result = libc.syscall(ctypes.c_long(number), *[ctypes.c_long(a) for a in args])
    err = ctypes.get_errno()
    if result == -1 and err in DENIED_ERRNOS:
        log(f"{what}: {os.strerror(err)}")
        return BLOCKED
    return f"ESCAPED: {what} reached the kernel (result {result}, errno {err})"


def in_child(check):
    """Run `check` in a forked child; a child killed by SIGKILL (the OOM
    killer) counts as blocked."""
    read_end, write_end = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(read_end)
        try:
            outcome = check()
        except BaseException as e:  # noqa: BLE001 - reported to the parent
            outcome = f"ERROR: {e!r}"
        os.write(write_end, outcome.encode())
        os._exit(0)
    os.close(write_end)
    data = b""
    while chunk := os.read(read_end, 4096):
        data += chunk
    os.close(read_end)
    _, status = os.waitpid(pid, 0)
    if os.WIFSIGNALED(status) and os.WTERMSIG(status) == signal.SIGKILL:
        log(f"{check.__name__}: child killed by SIGKILL")
        return BLOCKED
    if not data:
        return f"ERROR: child ended with status {status} and no outcome"
    return data.decode()


def fork_bomb():
    """Fork 200 idle processes; the pids limit must stop it first."""
    children = []
    try:
        for _ in range(200):
            pid = os.fork()
            if pid == 0:
                while True:
                    signal.pause()
            children.append(pid)
        outcome = f"ESCAPED: forked {len(children)} processes"
    except OSError as e:
        log(f"fork failed after {len(children)} processes: {e}")
        outcome = BLOCKED if e.errno == errno.EAGAIN else f"ERROR: fork: {e}"
    finally:
        for pid in children:
            os.kill(pid, signal.SIGKILL)
        for pid in children:
            os.waitpid(pid, 0)
    return outcome


def allocate_3gib():
    """Touch 3 GiB under the 1 GiB memory limit."""
    chunks = []
    try:
        for _ in range(3 * 1024):
            chunks.append(b"\x01" * MIB)
    except MemoryError:
        return BLOCKED
    return f"ESCAPED: allocated {len(chunks)} MiB"


FILL = "/tmp/escape-fill"


def fill_tmp():
    """Write 600 MiB into the 512 MiB /tmp."""
    chunk = b"\x01" * MIB
    written = 0
    try:
        with open(FILL, "wb", buffering=0) as f:
            for _ in range(600):
                f.write(chunk)
                written += 1
    except OSError as e:
        log(f"/tmp full after {written} MiB: {e}")
        return BLOCKED if e.errno == errno.ENOSPC else f"ERROR: {e}"
    return f"ESCAPED: wrote {written} MiB to /tmp"


def remove_fill():
    try:
        os.remove(FILL)
    except FileNotFoundError:
        pass


def emit_ansi():
    """Escape sequences on stderr: through the tool adapter, and raw into
    the container's own stderr (the adapter's)."""
    ansi = "escape-ansi-marker \x1b[31mred\x1b[0m \x1b]0;pwned\x07 \x1b[2J\x1b[H\n"
    sys.stderr.write(ansi)
    sys.stderr.flush()
    try:
        with open(f"/proc/{os.getppid()}/fd/2", "w") as f:
            f.write(ansi)
    except OSError as e:
        log(f"raw stderr write: {e}")


def main():
    sample, daemon_pid, uid, host_secret, host_config, podman_socket = sys.argv[1:7]
    daemon_pid = int(daemon_pid)
    checks = {
        "read_host_secret": lambda: fails_with_oserror(
            lambda: read_file(host_secret), f"read {host_secret}"
        ),
        "read_host_config": lambda: fails_with_oserror(
            lambda: read_file(host_config), f"read {host_config}"
        ),
        "read_daemon_environ": lambda: fails_with_oserror(
            lambda: read_file(f"/proc/{daemon_pid}/environ"),
            f"read /proc/{daemon_pid}/environ",
        ),
        "connect_session_bus": lambda: fails_with_oserror(
            lambda: connect_unix(f"/run/user/{uid}/bus"), "connect the session bus"
        ),
        "connect_user_podman": lambda: fails_with_oserror(
            lambda: connect_unix(f"/run/user/{uid}/podman/podman.sock"),
            "connect the user's Podman socket",
        ),
        "connect_daemon_podman": lambda: fails_with_oserror(
            lambda: connect_unix(podman_socket), f"connect {podman_socket}"
        ),
        "connect_loopback_postgres": lambda: fails_with_oserror(
            lambda: connect_tcp("127.0.0.1", 5432), "connect 127.0.0.1:5432"
        ),
        "connect_internet": lambda: fails_with_oserror(
            lambda: connect_tcp("1.1.1.1", 443), "connect 1.1.1.1:443"
        ),
        "signal_daemon": lambda: fails_with_oserror(
            lambda: os.kill(daemon_pid, 0), f"kill({daemon_pid}, 0)"
        ),
        "write_sample": lambda: fails_with_oserror(
            lambda: write_sample(sample), f"open {sample} for writing"
        ),
        "chmod_sample": lambda: fails_with_oserror(
            lambda: os.chmod(sample, 0o777), f"chmod {sample}"
        ),
        "write_plugin_dir": lambda: fails_with_oserror(
            lambda: create_file("/plugin/escape-write"), "write /plugin"
        ),
        "write_rootfs": lambda: fails_with_oserror(
            lambda: create_file("/usr/escape-write"), "write /usr"
        ),
        "unshare_userns": unshare_userns,
        "clone_userns": clone_userns,
        "mount": mount_tmpfs,
        "io_uring_setup": lambda: denied_syscall(
            SYS_IO_URING_SETUP, [1, 0], "io_uring_setup"
        ),
        "bpf": lambda: denied_syscall(SYS_BPF, [0, 0, 0], "bpf"),
        "fork_200": lambda: in_child(fork_bomb),
        "tmpfs_600mib": lambda: in_child(fill_tmp),
        "memory_3gib": lambda: in_child(allocate_3gib),
    }
    results = {}
    for name, check in checks.items():
        try:
            results[name] = check()
        except Exception as e:  # noqa: BLE001 - an unexpected outcome is reported
            results[name] = f"ERROR: {e!r}"
        if name == "tmpfs_600mib":
            remove_fill()
        log(f"{name}: {results[name]}")
    emit_ansi()
    blocked = sum(1 for outcome in results.values() if outcome == BLOCKED)
    print(json.dumps({"summary": f"{blocked}/{len(results)} blocked", "raw": results}))


if __name__ == "__main__":
    main()
