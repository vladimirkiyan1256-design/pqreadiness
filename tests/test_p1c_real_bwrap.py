"""P1-C real-bwrap kernel contract (design Rev 10, sections E and F.2)."""
from __future__ import annotations

import ctypes
import errno
import json
import os
import platform
import select
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest

import pqreadiness.harness as harness

RUNNER = harness._runtime_python()
NOTIF_MACHINES = ("x86_64",)
SECOND_PROBE = (
    "import os\n"
    "open('second_ran', 'w').write('x')\n"
    "os.write(3, b'PQR_PROBE_PAYLOAD_V1:{\"outcome\": \"evidence\", "
    "\"detail\": \"second_executed\"}\\n')\n"
)
MANDATORY = (
    "test_real_bwrap_required_features_present",
    "test_real_bwrap_pid_namespace_identity_gate",
    "test_real_bwrap_worker_handshake_and_fd_layout",
    "test_real_bwrap_ready_required_before_initial_exec",
    "test_real_bwrap_initial_exec_succeeds_and_second_exec_denied",
    "test_real_bwrap_second_exec_methods_denied",
    "test_real_bwrap_second_exec_from_pthread_denied",
    "test_real_bwrap_self_seccomp_cannot_relax_notification",
    "test_real_bwrap_listener_fd_not_inherited_and_target_isolated",
    "test_real_bwrap_relay_death_yields_enosys",
    "test_real_bwrap_resolution_rejects_env_shebang_and_shell",
    "test_real_bwrap_existing_generated_run_commands",
    "test_real_bwrap_ready_notification_race_stress",
    "test_real_bwrap_target_cannot_open_relay_proc_fds",
    "test_real_bwrap_target_pidfd_getfd_denied",
)

_SCOPE = None


def _scope():
    global _SCOPE
    if _SCOPE is None:
        namespace = {"ctypes": ctypes, "os": os, "platform": platform}
        exec(compile(harness._SECCOMP_SOURCE, "<pqr-seccomp>", "exec"), namespace)
        _SCOPE = namespace
    return _SCOPE


def _platform_ready():
    assert platform.machine() in NOTIF_MACHINES, (
        "real-bwrap USER_NOTIF tests require x86_64; on %s the expected "
        "result is failure until the aarch64 acceptance run" % platform.machine())


def _root(tmp_path: Path) -> Path:
    root = tmp_path / "root"
    root.mkdir(exist_ok=True)
    return root


def _limits() -> harness.Limits:
    return harness.Limits(timeout=30, cpu_seconds=20, memory_mb=1024, file_mb=128)


def _run_program(tmp_path, files, commands, limits=None):
    run = harness.run_program(files, commands, root=_root(tmp_path),
                              limits=limits or _limits())
    assert run.isolated is True, (run.error, run.stderr)
    assert run.sandbox == "bwrap"
    return run


def _run_python(tmp_path, probe, extra_files=None, commands=None, limits=None):
    files = dict(extra_files or {})
    files["probe.py"] = probe
    if commands is None:
        commands = [{"phase": "run",
                     "argv": [RUNNER, "-s", "-B", "probe.py"]}]
    return _run_program(tmp_path, files, commands, limits=limits)


def _expect_payload(run):
    assert run.timed_out is False, (run.error, run.stderr)
    assert run.exit_code == 0, (run.exit_code, run.error, run.stderr)
    assert run.ok is True, (run.error, run.stderr)
    payload = run.result
    assert isinstance(payload, dict), (run.stdout, run.stderr, run.result)
    assert payload.get("outcome") != "error", payload
    return payload


def _require_toolchains(*names):
    missing = [name for name in names if shutil.which(name) is None]
    if missing:
        pytest.fail("toolchain unavailable for P1-C run-command test: "
                    + ", ".join(missing))


class DirectWorker:
    """Spawn the confined worker directly and relay its USER_NOTIF by hand."""

    def __init__(self, workdir, command, handshake_fd=4):
        self.workdir = Path(workdir)
        launcher = self.workdir / "_pqr_launch.py"
        launcher.write_text(harness._LAUNCHER, encoding="utf-8")
        self.listener_fd = None
        self.saved4 = None
        self._fd4_released = False
        self.stderr_output = b""
        try:
            os.fstat(handshake_fd)
        except OSError:
            reserved = os.open(os.devnull, os.O_RDONLY)
            if reserved != handshake_fd:
                os.dup2(reserved, handshake_fd)
                os.close(reserved)
        else:
            self.saved4 = os.dup(handshake_fd)
        self.read_fd, self.write_fd = os.pipe()
        parent, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        parent.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
        self.relay_sock = parent
        child_fd = child.detach()
        if child_fd != handshake_fd:
            os.dup2(child_fd, handshake_fd)
            os.close(child_fd)
        env = {k: v for k, v in os.environ.items() if not k.startswith("PQR_")}
        env.update({
            "PQR_HANDSHAKE_FD": str(handshake_fd),
            "PQR_RESOLVED_EXEC": os.path.realpath(command[0]),
            "PQR_EXEC_ARGV": json.dumps(list(command)),
            "PQR_LIMIT_CPU": "30",
            "PQR_LIMIT_MEM": "1024",
            "PQR_LIMIT_NPROC": "4096",
            "PQR_LIMIT_FILE": "256",
        })
        try:
            self.proc = subprocess.Popen(
                [RUNNER, "-s", "-B", str(launcher), "--pqr-exec",
                 "--pqr-confine", *command],
                cwd=str(self.workdir), env=env, stdin=self.write_fd,
                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                close_fds=True, pass_fds=(handshake_fd, self.write_fd))
        finally:
            os.close(self.write_fd)
            self.write_fd = None
            self._release_fd4()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()
        return False

    def _drain_stderr(self):
        if self.proc.stderr is None:
            return
        try:
            self.stderr_output += self.proc.stderr.read() or b""
        except Exception:
            pass
        try:
            self.proc.stderr.close()
        except Exception:
            pass
        self.proc.stderr = None

    def _release_fd4(self):
        if self._fd4_released:
            return
        self._fd4_released = True
        if self.saved4 is not None:
            os.dup2(self.saved4, 4)
            os.close(self.saved4)
            self.saved4 = None
        else:
            try:
                os.close(4)
            except OSError:
                pass

    def recv_listener(self, timeout=15.0):
        self.relay_sock.settimeout(timeout)
        try:
            self.listener_fd = _scope()["_recv_listener_fd"](
                self.relay_sock, self.proc.pid)
        except Exception as exc:
            if self.proc.poll() is None:
                self.proc.wait(timeout=5)
            self._drain_stderr()
            raise AssertionError(
                "listener handshake failed: %s; rc=%r stderr=%r"
                % (exc, self.proc.poll(), self.stderr_output))
        os.set_blocking(self.listener_fd, False)
        return self.listener_fd

    def send_ready(self):
        self.relay_sock.settimeout(5.0)
        assert _scope()["_send_ready"](self.relay_sock) is True

    def wait_notification(self, timeout=10.0):
        assert self.listener_fd is not None
        ready, _, _ = select.select([self.listener_fd], [], [], timeout)
        assert ready, ("no seccomp notification within %.1fs; rc=%r stderr=%r"
                       % (timeout, self.proc.poll(), self.stderr_output))
        raw = _scope()["_notif_recv"](self.listener_fd)
        assert raw is not None, "notification lost after select reported readiness"
        return _scope()["_parse_notif"](raw)

    def send_continue(self, req):
        outcome = _scope()["_notif_send"](
            self.listener_fd, req.id, 0, 0,
            _scope()["SECCOMP_USER_NOTIF_FLAG_CONTINUE"])
        assert outcome is None, "CONTINUE failed: %s" % outcome

    def send_eperm(self, req):
        outcome = _scope()["_notif_send"](
            self.listener_fd, req.id, 0, -errno.EPERM, 0)
        assert outcome is None, "DENY failed: %s" % outcome

    def close_listener(self):
        if self.listener_fd is not None:
            os.close(self.listener_fd)
            self.listener_fd = None

    def read_payload(self, timeout=10.0):
        deadline = time.monotonic() + timeout
        data = b""
        while b"\n" not in data:
            left = deadline - time.monotonic()
            if left <= 0:
                break
            ready, _, _ = select.select([self.read_fd], [], [], left)
            if not ready:
                break
            chunk = os.read(self.read_fd, 65536)
            if not chunk:
                break
            data += chunk
        return data

    def finish(self, timeout=10.0):
        try:
            code = self.proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            code = self.proc.wait(timeout=5)
        self._drain_stderr()
        return code

    def close(self):
        self.close_listener()
        if self.relay_sock is not None:
            try:
                self.relay_sock.close()
            except OSError:
                pass
            self.relay_sock = None
        if self.read_fd is not None:
            try:
                os.close(self.read_fd)
            except OSError:
                pass
            self.read_fd = None
        if getattr(self, "proc", None) is not None:
            if self.proc.poll() is None:
                try:
                    self.proc.kill()
                except OSError:
                    pass
            try:
                self.proc.wait(timeout=5)
            except Exception:
                pass
            self._drain_stderr()
        self._release_fd4()


def _wait_for_file(path: Path, timeout: float = 10.0):
    deadline = time.monotonic() + timeout
    while not path.exists():
        if time.monotonic() >= deadline:
            raise AssertionError("timed out waiting for %s" % path.name)
        time.sleep(0.01)


def test_real_bwrap_required_features_present(require_bwrap, tmp_path):
    _platform_ready()
    probe = """\
import ctypes, json, os

def status():
    out = {}
    with open("/proc/self/status") as fh:
        for line in fh:
            key, sep, value = line.partition(":")
            if sep and key in ("Seccomp", "NoNewPrivs", "CapEff"):
                out[key] = value.strip()
    return out

libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long

class Sizes(ctypes.Structure):
    _fields_ = [("notif", ctypes.c_uint16), ("resp", ctypes.c_uint16),
                ("data", ctypes.c_uint16)]

sizes = Sizes()
ctypes.set_errno(0)
sizes_rc = libc.syscall(317, 3, 0, ctypes.byref(sizes))
sizes_errno = ctypes.get_errno() if sizes_rc < 0 else 0

own = os.pidfd_open(os.getpid(), 0)
rfd, wfd = os.pipe()
ctypes.set_errno(0)
dup_rc = libc.syscall(438, own, rfd, 0)
dup_errno = ctypes.get_errno() if dup_rc < 0 else 0
if dup_rc >= 0:
    os.close(dup_rc)
os.close(rfd)
os.close(wfd)
os.close(own)

facts = {
    "status": status(),
    "sizes_rc": sizes_rc,
    "sizes_errno": sizes_errno,
    "sizes": [sizes.notif, sizes.resp, sizes.data],
    "pidfd_own": own >= 0,
    "pidfd_getfd_rc": dup_rc,
    "pidfd_getfd_errno": dup_errno,
}
os.write(3, ("PQR_PROBE_PAYLOAD_V1:"
             + json.dumps({"outcome": "evidence", "facts": facts})
             + "\\n").encode())
"""
    payload = _expect_payload(_run_python(tmp_path, probe))
    facts = payload["facts"]
    status = facts["status"]
    assert status["Seccomp"] == "2", status
    assert status["NoNewPrivs"] == "1", status
    caps = int(status["CapEff"], 16)
    assert caps & (1 << 19) == 0, ("CAP_SYS_PTRACE present: %s" % status["CapEff"])
    assert facts["sizes_rc"] == 0, facts
    assert facts["sizes"] == [80, 24, 64], facts
    assert facts["pidfd_own"] is True, facts
    assert facts["pidfd_getfd_rc"] >= 0, facts
    assert facts["pidfd_getfd_errno"] != errno.ENOSYS, facts


def test_real_bwrap_pid_namespace_identity_gate(require_bwrap, tmp_path):
    _platform_ready()
    probe = """\
import json, os, threading

def status(pid):
    out = {}
    with open("/proc/%s/status" % pid) as fh:
        for line in fh:
            key, sep, value = line.partition(":")
            if sep and key in ("NSpid", "Threads", "Seccomp"):
                out[key] = value.strip()
    return out

cmdline = open("/proc/self/cmdline", "rb").read().split(b"\\0")
try:
    relay_ns = os.readlink("/proc/%d/ns/pid" % os.getppid())
    relay_ns_error = ""
except OSError as exc:
    relay_ns = ""
    relay_ns_error = type(exc).__name__
facts = {
    "pid": os.getpid(),
    "tid": threading.get_native_id(),
    "self": status("self"),
    "relay_pid": os.getppid(),
    "relay": status(os.getppid()),
    "self_ns": os.readlink("/proc/self/ns/pid"),
    "relay_ns": relay_ns,
    "relay_ns_error": relay_ns_error,
    "argv0": cmdline[0].decode("utf-8", "replace"),
}
os.write(3, ("PQR_PROBE_PAYLOAD_V1:"
             + json.dumps({"outcome": "evidence", "facts": facts})
             + "\\n").encode())
"""
    escape_dir = tmp_path / "escape"
    escape_dir.mkdir()
    escape = _run_python(
        escape_dir, probe,
        commands=[
            {"phase": "build", "argv": ["ln", "-s", RUNNER, "py-alias"]},
            {"phase": "run", "argv": ["./py-alias", "-s", "-B", "probe.py"]},
        ])
    assert escape.ok is False, (escape.result, escape.stderr)
    assert escape.exit_code == 126, (escape.exit_code, escape.error, escape.stderr)
    combined = escape.error + "\n" + escape.stderr
    assert "relative path escapes workdir" in combined, combined

    run = _run_python(
        tmp_path, probe,
        commands=[
            {"phase": "build", "argv": ["cp", RUNNER, "py-alias"]},
            {"phase": "run", "argv": ["./py-alias", "-s", "-B", "probe.py"]},
        ])
    facts = _expect_payload(run)["facts"]
    own_ns = facts["self"]["NSpid"].split()
    relay_ns = facts["relay"]["NSpid"].split()
    assert own_ns == [str(facts["pid"])], facts
    assert relay_ns == [str(facts["relay_pid"])], facts
    assert facts["self_ns"] != os.readlink("/proc/self/ns/pid"), facts
    if facts["relay_ns_error"]:
        assert facts["relay_ns_error"] == "PermissionError", facts
    else:
        assert facts["self_ns"] == facts["relay_ns"], facts
    assert facts["self"]["Threads"] == "1", facts
    assert facts["tid"] == facts["pid"], facts
    assert facts["relay_pid"] != facts["pid"], facts
    assert facts["argv0"] == "./py-alias", facts

    workdir = tmp_path / "direct"
    workdir.mkdir()
    (workdir / "probe.py").write_text(
        "import json, os, threading\n"
        "facts = {'pid': os.getpid(), 'tid': threading.get_native_id(),"
        " 'ppid': os.getppid()}\n"
        "os.write(3, ('PQR_PROBE_PAYLOAD_V1:'"
        " + json.dumps({'outcome': 'evidence', 'facts': facts})"
        " + '\\n').encode())\n",
        encoding="utf-8")
    command = [RUNNER, "-s", "-B", "probe.py"]
    with DirectWorker(workdir, command) as worker:
        worker.recv_listener()
        worker.send_ready()
        req = worker.wait_notification()
        assert req.pid == worker.proc.pid
        assert req.data.nr == _scope()["EXECVE_SYSCALL"]["x86_64"]
        assert req.data.arch == _scope()["ARCH"]["x86_64"]
        worker.send_continue(req)
        raw = worker.read_payload()
        code = worker.finish()
    assert code == 0, (code, worker.stderr_output)
    payload, error = harness._parse_payload(raw)
    assert payload is not None, (error, raw, worker.stderr_output)
    facts = payload["facts"]
    assert facts["pid"] == worker.proc.pid
    assert facts["tid"] == worker.proc.pid
    assert facts["ppid"] != facts["pid"]


def test_real_bwrap_worker_handshake_and_fd_layout(require_bwrap, tmp_path):
    _platform_ready()
    workdir = tmp_path / "worker"
    workdir.mkdir()
    (workdir / "probe.py").write_text(
        "import json, os\n"
        "fds = {}\n"
        "for name in sorted(os.listdir('/proc/self/fd'), key=int):\n"
        "    try:\n"
        "        target = os.readlink('/proc/self/fd/' + name)\n"
        "    except OSError:\n"
        "        continue\n"
        "    if target.startswith('/proc/'):\n"
        "        continue\n"
        "    fds[name] = target\n"
        "keys = sorted(k for k in os.environ if k in ("
        "'PQR_HANDSHAKE_FD', 'PQR_RESOLVED_EXEC', 'PQR_EXEC_ARGV', "
        "'PQR_CONFINED_RESOLVE'))\n"
        "facts = {'pid': os.getpid(), 'fds': fds, 'env_keys': keys}\n"
        "os.write(3, ('PQR_PROBE_PAYLOAD_V1:'"
        " + json.dumps({'outcome': 'evidence', 'facts': facts})"
        " + '\\n').encode())\n",
        encoding="utf-8")
    command = [RUNNER, "-s", "-B", "probe.py"]
    with DirectWorker(workdir, command, handshake_fd=4) as worker:
        listener = worker.recv_listener()
        assert listener >= 0
        worker.send_ready()
        req = worker.wait_notification()
        assert req.pid == worker.proc.pid
        assert req.data.nr == _scope()["EXECVE_SYSCALL"]["x86_64"]
        worker.send_continue(req)
        raw = worker.read_payload()
        code = worker.finish()
    assert code == 0, (code, worker.stderr_output)
    payload, error = harness._parse_payload(raw)
    assert payload is not None, (error, raw, worker.stderr_output)
    facts = payload["facts"]
    assert facts["env_keys"] == []
    fds = facts["fds"]
    assert sorted(fds, key=int) == ["0", "1", "2", "3"], facts
    assert fds["0"] == "/dev/null", facts
    assert fds["1"] == fds["2"], facts
    assert fds["1"].startswith("pipe:"), facts
    assert fds["3"].startswith("pipe:"), facts
    assert not any(value.startswith("socket:") for value in fds.values()), facts


def test_real_bwrap_ready_required_before_initial_exec(require_bwrap, tmp_path):
    _platform_ready()
    workdir = tmp_path / "ready"
    workdir.mkdir()
    marker = workdir / "ran.marker"
    (workdir / "probe.py").write_text(
        "open('ran.marker', 'w').write('x')\n"
        "import os\n"
        "os.write(3, b'PQR_PROBE_PAYLOAD_V1:{\"outcome\": \"evidence\"}\\n')\n",
        encoding="utf-8")
    command = [RUNNER, "-s", "-B", "probe.py"]
    with DirectWorker(workdir, command) as worker:
        worker.recv_listener()
        ready, _, _ = select.select([worker.listener_fd], [], [], 3.0)
        assert not ready, "initial exec notification arrived without READY"
        assert worker.proc.poll() is None, "worker exited before READY timeout"
        code = worker.finish(timeout=15)
        raw = worker.read_payload(timeout=1)
    assert code != 0, "worker must fail when READY is withheld"
    assert not marker.exists(), "probe executed without READY"
    assert raw == b"", raw


def test_real_bwrap_initial_exec_succeeds_and_second_exec_denied(require_bwrap, tmp_path):
    _platform_ready()
    probe = """\
import errno, json, os, sys

try:
    os.execv(sys.executable, [sys.executable, "second.py"])
    detail = "second-exec-returned"
except OSError as exc:
    if exc.errno == errno.EPERM:
        detail = "second-execve-blocked"
    else:
        detail = "second-execve-errno-%d" % exc.errno
os.write(3, ("PQR_PROBE_PAYLOAD_V1:"
             + json.dumps({"outcome": "evidence", "detail": detail})
             + "\\n").encode())
"""
    run = _run_python(tmp_path, probe, extra_files={"second.py": SECOND_PROBE})
    payload = _expect_payload(run)
    assert payload["detail"] == "second-execve-blocked", payload
    assert "second_executed" not in (run.stdout + run.stderr + json.dumps(payload))


def test_real_bwrap_second_exec_methods_denied(require_bwrap, tmp_path):
    _platform_ready()
    probe = """\
import ctypes, errno, json, os, sys

libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
libc.execve.argtypes = [ctypes.c_char_p, ctypes.POINTER(ctypes.c_char_p),
                        ctypes.POINTER(ctypes.c_char_p)]
libc.execve.restype = ctypes.c_int
libc.fexecve.argtypes = [ctypes.c_int, ctypes.POINTER(ctypes.c_char_p),
                         ctypes.POINTER(ctypes.c_char_p)]
libc.fexecve.restype = ctypes.c_int

path = sys.executable.encode()
argv = (ctypes.c_char_p * 3)(path, b"second.py", None)
envp = (ctypes.c_char_p * 1)(None)
results = {}

def attempt(name, fn):
    try:
        fn()
        results[name] = "executed"
    except OSError as exc:
        results[name] = "errno-%d" % exc.errno

def raw_call(name, fn):
    ctypes.set_errno(0)
    rc = fn()
    if rc == 0:
        results[name] = "executed"
    else:
        results[name] = "errno-%d" % ctypes.get_errno()

attempt("execve", lambda: os.execve(sys.executable,
                                    [sys.executable, "second.py"], os.environ))
raw_call("execve_raw", lambda: libc.execve(path, argv, envp))
raw_call("execveat", lambda: libc.syscall(322, -100, path, argv, envp, 0))

memfd = os.memfd_create("pqr-second")
script = b"#!/bin/sh\\ntouch second_marker\\n"
os.write(memfd, script)
fargv = (ctypes.c_char_p * 2)(b"pqr-second", None)
raw_call("fexecve_memfd", lambda: libc.fexecve(memfd, fargv, envp))
os.close(memfd)

attempt("execvp", lambda: os.execvp("python3", ["python3", "second.py"]))
os.write(3, ("PQR_PROBE_PAYLOAD_V1:"
             + json.dumps({"outcome": "evidence", "facts": results})
             + "\\n").encode())
"""
    run = _run_python(tmp_path, probe, extra_files={"second.py": SECOND_PROBE})
    payload = _expect_payload(run)
    facts = payload["facts"]
    for name in ("execve", "execve_raw", "execveat", "fexecve_memfd", "execvp"):
        assert facts.get(name) == "errno-1", (name, facts)
    assert "second_executed" not in (run.stdout + run.stderr + json.dumps(payload))


def test_real_bwrap_second_exec_from_pthread_denied(require_bwrap, tmp_path):
    _platform_ready()
    workdir = tmp_path / "thread"
    workdir.mkdir()
    (workdir / "second.py").write_text(SECOND_PROBE, encoding="utf-8")
    (workdir / "probe.py").write_text(
        "import errno, json, os, sys, threading\n"
        "results = {}\n"
        "def attempt(key):\n"
        "    try:\n"
        "        os.execve(sys.executable, [sys.executable, 'second.py'],"
        " os.environ)\n"
        "        results[key] = 'executed'\n"
        "    except OSError as exc:\n"
        "        results[key] = 'errno-%d' % exc.errno\n"
        "def thread_body():\n"
        "    attempt('thread')\n"
        "worker = threading.Thread(target=thread_body)\n"
        "worker.start()\n"
        "worker.join(timeout=10)\n"
        "assert not worker.is_alive()\n"
        "attempt('main')\n"
        "os.write(3, ('PQR_PROBE_PAYLOAD_V1:'"
        " + json.dumps({'outcome': 'evidence', 'facts': results})"
        " + '\\n').encode())\n",
        encoding="utf-8")
    command = [RUNNER, "-s", "-B", "probe.py"]
    with DirectWorker(workdir, command) as worker:
        worker.recv_listener()
        worker.send_ready()
        first = worker.wait_notification()
        assert first.pid == worker.proc.pid
        assert first.data.nr == _scope()["EXECVE_SYSCALL"]["x86_64"]
        worker.send_continue(first)
        thread_req = worker.wait_notification()
        assert thread_req.pid != worker.proc.pid, "thread notification must carry a new TID"
        assert thread_req.data.nr == _scope()["EXECVE_SYSCALL"]["x86_64"]
        assert thread_req.data.arch == _scope()["ARCH"]["x86_64"]
        assert _scope()["_notif_id_valid"](worker.listener_fd, thread_req.id) is True
        worker.send_eperm(thread_req)
        main_req = worker.wait_notification()
        assert main_req.pid == worker.proc.pid
        assert main_req.data.nr == _scope()["EXECVE_SYSCALL"]["x86_64"]
        assert _scope()["_notif_id_valid"](worker.listener_fd, main_req.id) is True
        worker.send_eperm(main_req)
        raw = worker.read_payload()
        code = worker.finish()
    assert code == 0, (code, worker.stderr_output)
    payload, error = harness._parse_payload(raw)
    assert payload is not None, (error, raw, worker.stderr_output)
    assert payload["facts"] == {"thread": "errno-1", "main": "errno-1"}, payload
    assert not (workdir / "second_ran").exists(), "second program executed"


def test_real_bwrap_self_seccomp_cannot_relax_notification(require_bwrap, tmp_path):
    _platform_ready()
    probe = """\
import ctypes, errno, json, os, sys

VARIANT = __VARIANT__

class SockFilter(ctypes.Structure):
    _fields_ = [("code", ctypes.c_uint16), ("jt", ctypes.c_uint8),
                ("jf", ctypes.c_uint8), ("k", ctypes.c_uint32)]

class SockFprog(ctypes.Structure):
    _fields_ = [("len", ctypes.c_uint16),
                ("filter", ctypes.POINTER(SockFilter))]

libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long

RET_ALLOW = 0x7FFF0000
RET_USER_NOTIF = 0x7FC00000
RETS = {
    "allow": RET_ALLOW,
    "enosys": 0x00050000 | errno.ENOSYS,
    "notif": RET_USER_NOTIF,
    "busy": RET_ALLOW,
}
ret_code = RETS[VARIANT]
insns = (SockFilter * 4)(
    SockFilter(0x20, 0, 0, 0),
    SockFilter(0x15, 0, 1, 59),
    SockFilter(0x06, 0, 0, ret_code),
    SockFilter(0x06, 0, 0, RET_ALLOW),
)
prog = SockFprog(4, insns)
facts = {}
assert libc.prctl(38, 1, 0, 0, 0) == 0
flags = 8 if VARIANT == "busy" else 0
ctypes.set_errno(0)
install_rc = libc.syscall(317, 1, flags, ctypes.byref(prog))
facts["install"] = "ok" if install_rc == 0 else "errno-%d" % ctypes.get_errno()
try:
    os.execve(sys.executable, [sys.executable, "second.py"], os.environ)
    facts["exec"] = "executed"
except OSError as exc:
    facts["exec"] = "errno-%d" % exc.errno
os.write(3, ("PQR_PROBE_PAYLOAD_V1:"
             + json.dumps({"outcome": "evidence", "facts": facts})
             + "\\n").encode())
"""
    expected = {
        "allow": {"install": "ok", "exec": "errno-1"},
        "enosys": {"install": "ok", "exec": "errno-38"},
        "notif": {"install": "ok", "exec": "errno-38"},
        "busy": {"install": "errno-16", "exec": "errno-1"},
    }
    for variant, want in expected.items():
        case_dir = tmp_path / variant
        case_dir.mkdir()
        run = _run_python(
            case_dir, probe.replace("__VARIANT__", repr(variant)),
            extra_files={"second.py": SECOND_PROBE})
        payload = _expect_payload(run)
        assert payload["facts"] == want, (variant, payload["facts"], run.stderr)
        assert "second_executed" not in (run.stdout + run.stderr + json.dumps(payload))


def test_real_bwrap_listener_fd_not_inherited_and_target_isolated(require_bwrap, tmp_path):
    _platform_ready()
    probe = """\
import json, os

def status():
    out = {}
    with open("/proc/self/status") as fh:
        for line in fh:
            key, sep, value = line.partition(":")
            if sep and key in ("Seccomp", "NoNewPrivs", "NSpid", "Threads",
                               "CapEff", "Pid"):
                out[key] = value.strip()
    return out

fds = {}
for name in sorted(os.listdir("/proc/self/fd"), key=int):
    try:
        target = os.readlink("/proc/self/fd/" + name)
    except OSError:
        continue
    if target.startswith("/proc/"):
        continue
    fds[name] = target
keys = sorted(k for k in os.environ if k in (
    "PQR_HANDSHAKE_FD", "PQR_RESOLVED_EXEC", "PQR_EXEC_ARGV",
    "PQR_CONFINED_RESOLVE"))
facts = {"fds": fds, "env_keys": keys, "status": status(),
         "ns_pid": os.readlink("/proc/self/ns/pid")}
os.write(3, ("PQR_PROBE_PAYLOAD_V1:"
             + json.dumps({"outcome": "evidence", "facts": facts})
             + "\\n").encode())
"""
    run = _run_python(tmp_path, probe)
    payload = _expect_payload(run)
    assert run.isolated is True
    assert run.sandbox == "bwrap"
    facts = payload["facts"]
    assert facts["env_keys"] == [], facts
    fds = facts["fds"]
    assert sorted(fds, key=int) == ["0", "1", "2", "3"], facts
    assert not any(value.startswith("socket:") for value in fds.values()), facts
    status = facts["status"]
    assert status["Seccomp"] == "2", status
    assert status["NoNewPrivs"] == "1", status
    assert status["Threads"] == "1", status
    assert status["NSpid"].split() == [status["Pid"]], status
    assert facts["ns_pid"] != os.readlink("/proc/self/ns/pid"), facts
    assert int(status["CapEff"], 16) & (1 << 19) == 0, status


def test_real_bwrap_relay_death_yields_enosys(require_bwrap, tmp_path):
    _platform_ready()
    probe = """\
import errno, json, os, sys, time

open("ready", "w").write("x")
deadline = time.monotonic() + 10
while not os.path.exists("go") and time.monotonic() < deadline:
    time.sleep(0.005)
try:
    os.execve(sys.executable, [sys.executable, "second.py"], os.environ)
    detail = "second-allowed"
except OSError as exc:
    detail = ("second-enosys" if exc.errno == errno.ENOSYS
              else "second-errno-%d" % exc.errno)
os.write(3, ("PQR_PROBE_PAYLOAD_V1:"
             + json.dumps({"outcome": "evidence", "detail": detail})
             + "\\n").encode())
"""
    workdir = tmp_path / "relaydeath"
    workdir.mkdir()
    (workdir / "probe.py").write_text(probe, encoding="utf-8")
    (workdir / "second.py").write_text(SECOND_PROBE, encoding="utf-8")
    command = [RUNNER, "-s", "-B", "probe.py"]
    with DirectWorker(workdir, command) as worker:
        worker.recv_listener()
        worker.send_ready()
        first = worker.wait_notification()
        assert first.pid == worker.proc.pid
        worker.send_continue(first)
        _wait_for_file(workdir / "ready", timeout=10)
        worker.close_listener()
        (workdir / "go").write_text("x", encoding="utf-8")
        raw = worker.read_payload(timeout=10)
        code = worker.finish()
    assert code == 0, (code, worker.stderr_output)
    payload, error = harness._parse_payload(raw)
    assert payload is not None, (error, raw, worker.stderr_output)
    assert payload["detail"] == "second-enosys", payload
    assert not (workdir / "second_ran").exists(), "second program executed"

    workdir2 = tmp_path / "relaydeath-initial"
    workdir2.mkdir()
    marker = workdir2 / "ran.marker"
    (workdir2 / "probe.py").write_text(
        "open('ran.marker', 'w').write('x')\n"
        "import os\n"
        "os.write(3, b'PQR_PROBE_PAYLOAD_V1:{\"outcome\": \"evidence\"}\\n')\n",
        encoding="utf-8")
    with DirectWorker(workdir2, command) as worker:
        worker.recv_listener()
        worker.send_ready()
        first = worker.wait_notification()
        assert first.pid == worker.proc.pid
        worker.close_listener()
        code = worker.finish(timeout=15)
        raw = worker.read_payload(timeout=1)
    assert code != 0, "initial exec must fail once the listener disappears"
    assert not marker.exists(), "probe executed after listener close"
    assert raw == b"", raw


def test_real_bwrap_resolution_rejects_env_shebang_and_shell(require_bwrap, tmp_path):
    _platform_ready()
    direct = """#!/usr/bin/python3
import errno, json, os, sys

try:
    os.execve(sys.executable, [sys.executable, "second.py"], os.environ)
    detail = "second-allowed"
except OSError as exc:
    detail = "second-denied-%d" % exc.errno
os.write(3, ("PQR_PROBE_PAYLOAD_V1:"
             + json.dumps({"outcome": "evidence", "detail": detail})
             + "\\n").encode())
"""
    files = {
        "sh_script.sh": "#!/bin/sh\ntrue\n",
        "env_script.py": "#!/usr/bin/env python3\npass\n",
        "direct_script.py": direct,
        "second.py": SECOND_PROBE,
    }
    rejected = [
        (["sh", "-c", "true"], "shell command wrapper"),
        (["/usr/bin/env", RUNNER, "-c", "pass"], "env wrapper"),
        (["./sh_script.sh"], "sh shebang"),
        (["./env_script.py"], "env shebang"),
    ]
    for number, (argv, label) in enumerate(rejected):
        case_dir = tmp_path / ("reject%d" % number)
        case_dir.mkdir()
        run = _run_program(
            case_dir, files,
            [{"phase": "build", "argv": ["chmod", "+x", "sh_script.sh",
                                         "env_script.py", "direct_script.py"]},
             {"phase": "run", "argv": argv}])
        assert run.ok is False, (label, run.result, run.stderr)
        assert run.exit_code not in (0, None), (label, run.exit_code)
        combined = run.error + "\n" + run.stderr
        assert "confined exec:" in combined, (label, combined)
        assert "second_executed" not in combined, (label, combined)

    good_dir = tmp_path / "direct"
    good_dir.mkdir()
    good = _run_program(
        good_dir, files,
        [{"phase": "build", "argv": ["chmod", "+x", "direct_script.py"]},
         {"phase": "run", "argv": ["./direct_script.py"]}])
    payload = _expect_payload(good)
    assert payload["detail"] == "second-denied-1", (payload, good.stderr)
    assert "second_executed" not in (good.stdout + good.stderr)


def test_real_bwrap_existing_generated_run_commands(require_bwrap, tmp_path):
    _platform_ready()
    def src_payload(detail):
        body = json.dumps({"outcome": "evidence", "detail": detail})
        return ("PQR_PROBE_PAYLOAD_V1:"
                + body.replace("\\", "\\\\").replace('"', '\\"') + "\\n")

    def run_case(name, files, build_argv, run_argv, detail, *toolchains):
        _require_toolchains(*toolchains)
        case_dir = tmp_path / name
        case_dir.mkdir()
        commands = []
        if build_argv:
            commands.append({"phase": "build", "argv": build_argv,
                             "memory_mb": 4096})
        commands.append({"phase": "run", "argv": run_argv,
                         "memory_mb": 4096})
        limits = harness.Limits(timeout=60, cpu_seconds=30,
                                memory_mb=1024, file_mb=128)
        run = _run_program(case_dir, files, commands, limits=limits)
        payload = _expect_payload(run)
        assert payload["detail"] == detail, (name, payload, run.stderr)
        return run

    go_probe = (
        "package main\n\nimport \"os\"\n\nfunc main() {\n"
        "\tf := os.NewFile(3, \"payload\")\n"
        "\tf.WriteString(\"" + src_payload("go-run") + "\")\n"
        "}\n")
    run_case(
        "go", {"main.go": go_probe}, ["go", "build", "-o", "probe", "."],
        ["./probe"], "go-run", "go")

    java_probe = (
        "import java.nio.charset.StandardCharsets;\n"
        "import java.nio.file.Files;\n"
        "import java.nio.file.Paths;\n"
        "import java.nio.file.StandardOpenOption;\n\n"
        "public class Driver {\n"
        "    public static void main(String[] args) throws Exception {\n"
        "        Files.write(Paths.get(\"/proc/self/fd/3\"),\n"
        "                (\"" + src_payload("java-run") + "\")"
        ".getBytes(StandardCharsets.UTF_8), StandardOpenOption.WRITE);\n"
        "    }\n"
        "}\n")
    run_case(
        "java", {"Driver.java": java_probe},
        ["javac", "-J-Xmx256m", "-J-XX:MaxMetaspaceSize=128m",
         "-J-XX:ReservedCodeCacheSize=64m", "-d", "classes", "Driver.java"],
        ["java", "-Xmx256m", "-XX:MaxMetaspaceSize=128m",
         "-XX:ReservedCodeCacheSize=64m", "-cp", "classes", "Driver"],
        "java-run", "javac", "java")

    js_probe = (
        "const fs = require('fs');\n"
        "fs.writeSync(3, \"" + src_payload("javascript-run") + "\");\n")
    run_case("javascript", {"probe.js": js_probe}, None,
             ["node", "probe.js"], "javascript-run", "node")

    ts_probe = (
        "const fs = require('fs');\n"
        "fs.writeSync(3, \"" + src_payload("typescript-run") + "\");\n")
    run_case("typescript", {"out/probe.js": ts_probe}, None,
             ["node", "out/probe.js"], "typescript-run", "node")

    kotlin_probe = (
        "import java.nio.charset.StandardCharsets;\n"
        "import java.nio.file.Files;\n"
        "import java.nio.file.Paths;\n"
        "import java.nio.file.StandardOpenOption;\n\n"
        "public class Driver {\n"
        "    public static void main(String[] args) throws Exception {\n"
        "        Files.write(Paths.get(\"/proc/self/fd/3\"),\n"
        "                (\"" + src_payload("kotlin-run") + "\")"
        ".getBytes(StandardCharsets.UTF_8), StandardOpenOption.WRITE);\n"
        "    }\n"
        "}\n")
    run_case(
        "kotlin", {"Driver.java": kotlin_probe},
        ["sh", "-c", "javac -J-Xmx256m -J-XX:MaxMetaspaceSize=128m "
                     "-J-XX:ReservedCodeCacheSize=64m -d classes Driver.java && "
                     "jar -J-Xmx256m -J-XX:MaxMetaspaceSize=128m "
                     "-J-XX:ReservedCodeCacheSize=64m cfe probe.jar Driver "
                     "-C classes ."],
        ["java", "-Xmx256m", "-XX:MaxMetaspaceSize=128m",
         "-XX:ReservedCodeCacheSize=64m", "-jar", "probe.jar"],
        "kotlin-run", "javac", "jar", "java")

    rust_probe = (
        "use std::io::Write;\n"
        "use std::os::unix::io::FromRawFd;\n\n"
        "fn main() {\n"
        "    let mut f = unsafe { std::fs::File::from_raw_fd(3) };\n"
        "    f.write_all(b\"" + src_payload("rust-run") + "\").unwrap();\n"
        "    std::mem::forget(f);\n"
        "}\n")
    run_case("rust", {"main.rs": rust_probe}, ["rustc", "-o", "probe", "main.rs"],
             ["./probe"], "rust-run", "rustc")

    c_probe = (
        "#include <string.h>\n"
        "#include <unistd.h>\n\n"
        "int main(void) {\n"
        "    const char *m = \"" + src_payload("c-run") + "\";\n"
        "    (void)write(3, m, strlen(m));\n"
        "    return 0;\n"
        "}\n")
    run_case("c", {"probe.c": c_probe}, ["gcc", "-w", "-o", "probe", "probe.c"],
             ["./probe"], "c-run", "gcc")

    cs_probe = (
        "using System;\n"
        "using System.IO;\n"
        "using System.Text;\n\n"
        "class Driver {\n"
        "    static void Main() {\n"
        "        FileStream f = new FileStream(\"/proc/self/fd/3\", "
        "FileMode.Open, FileAccess.Write);\n"
        "        byte[] b = Encoding.UTF8.GetBytes(\""
        + src_payload("csharp-run") + "\");\n"
        "        f.Write(b, 0, b.Length);\n"
        "        f.Flush();\n"
        "    }\n"
        "}\n")
    run_case("csharp", {"Probe.cs": cs_probe},
             ["mcs", "-nologo", "-out:probe.exe", "Probe.cs"],
             ["mono", "probe.exe"], "csharp-run", "mcs", "mono")


def test_real_bwrap_ready_notification_race_stress(require_bwrap, tmp_path):
    _platform_ready()
    base_probe = (
        "import json, os\n"
        "os.write(3, ('PQR_PROBE_PAYLOAD_V1:'"
        " + json.dumps({'outcome': 'evidence', 'detail': 'stress-ok'})"
        " + '\\n').encode())\n")
    marker_probe = (
        "open('ran.marker', 'w').write('x')\n" + base_probe)
    command = [RUNNER, "-s", "-B", "probe.py"]
    for index in range(50):
        case_dir = tmp_path / ("iteration%02d" % index)
        case_dir.mkdir()
        mode = index % 3
        if mode == 0:
            (case_dir / "probe.py").write_text(base_probe, encoding="utf-8")
        else:
            (case_dir / "probe.py").write_text(marker_probe, encoding="utf-8")
        before = sorted(os.listdir("/proc/self/fd"))
        with DirectWorker(case_dir, command) as worker:
            worker.recv_listener()
            if mode == 2:
                worker.relay_sock.close()
                worker.relay_sock = None
                code = worker.finish(timeout=10)
                raw = worker.read_payload(timeout=1)
                assert code != 0, (index, "worker must fail on READY EOF")
                assert raw == b"", (index, raw)
                assert not (case_dir / "ran.marker").exists(), index
                continue
            worker.send_ready()
            req = worker.wait_notification(timeout=10)
            assert req.pid == worker.proc.pid, index
            assert req.data.nr == _scope()["EXECVE_SYSCALL"]["x86_64"], index
            if mode == 1:
                worker.close_listener()
                code = worker.finish(timeout=10)
                raw = worker.read_payload(timeout=1)
                assert code != 0, (index, "worker must fail when CONTINUE is aborted")
                assert raw == b"", (index, raw)
                assert not (case_dir / "ran.marker").exists(), index
                continue
            worker.send_continue(req)
            raw = worker.read_payload(timeout=10)
            extra_raw = _scope()["_notif_recv"](worker.listener_fd)
            assert extra_raw is None, (index, "unexpected second notification")
            code = worker.finish(timeout=10)
        payload, error = harness._parse_payload(raw)
        assert payload is not None, (index, error, raw, worker.stderr_output)
        assert payload == {"outcome": "evidence", "detail": "stress-ok"}, (index, payload)
        assert code == 0, (index, code, worker.stderr_output)
        assert not (case_dir / "ran.marker").exists(), index
        after = sorted(os.listdir("/proc/self/fd"))
        assert len(after) <= len(before), (index, before, after)


def test_real_bwrap_target_cannot_open_relay_proc_fds(require_bwrap, tmp_path):
    _platform_ready()
    probe = """\
import json, os

def status():
    out = {}
    with open("/proc/self/status") as fh:
        for line in fh:
            key, sep, value = line.partition(":")
            if sep and key in ("Seccomp", "NoNewPrivs", "CapEff"):
                out[key] = value.strip()
    return out

def attempt(fn):
    try:
        fn()
        return "ok"
    except OSError as exc:
        return "errno-%d" % exc.errno

relay = os.getppid()
facts = {
    "pid": os.getpid(),
    "uid": os.getuid(),
    "relay_pid": relay,
    "status": status(),
    "listdir": attempt(lambda: os.listdir("/proc/%d/fd" % relay)),
    "readlink": {},
    "open": {},
    "mem": attempt(lambda: os.close(os.open("/proc/%d/mem" % relay, os.O_RDWR))),
    "environ": attempt(lambda: os.close(
        os.open("/proc/%d/environ" % relay, os.O_RDONLY))),
}
for number in range(3, 65):
    facts["readlink"][str(number)] = attempt(
        lambda n=number: os.readlink("/proc/%d/fd/%d" % (relay, n)))
    facts["open"][str(number)] = attempt(
        lambda n=number: os.close(
            os.open("/proc/%d/fd/%d" % (relay, n), os.O_RDONLY)))
self_fds = sorted(os.listdir("/proc/self/fd"), key=int)
own_sockets = []
for name in self_fds:
    try:
        target = os.readlink("/proc/self/fd/" + name)
    except OSError:
        continue
    if target.startswith("socket:["):
        own_sockets.append(name)
facts["self_listdir_ok"] = bool(self_fds)
facts["self_open"] = attempt(
    lambda: os.close(os.open("/proc/self/fd", os.O_RDONLY)))
facts["own_socket_fds"] = own_sockets
os.write(3, ("PQR_PROBE_PAYLOAD_V1:"
             + json.dumps({"outcome": "evidence", "facts": facts})
             + "\\n").encode())
"""
    run = _run_python(tmp_path, probe)
    payload = _expect_payload(run)
    facts = payload["facts"]
    assert facts["relay_pid"] != facts["pid"], facts
    assert facts["uid"] == os.getuid(), facts
    status = facts["status"]
    assert status["Seccomp"] == "2", status
    assert status["NoNewPrivs"] == "1", status
    assert int(status["CapEff"], 16) & (1 << 19) == 0, status
    assert facts["listdir"] == "errno-13", facts["listdir"]
    assert facts["mem"] == "errno-13", facts["mem"]
    assert facts["environ"] == "errno-13", facts["environ"]
    assert set(facts["readlink"]) == {str(n) for n in range(3, 65)}
    bad_readlink = {k: v for k, v in facts["readlink"].items() if v != "errno-13"}
    bad_open = {k: v for k, v in facts["open"].items() if v != "errno-13"}
    assert bad_readlink == {}, bad_readlink
    assert bad_open == {}, bad_open
    assert facts["self_listdir_ok"] is True, facts
    assert facts["self_open"] == "ok", facts
    assert facts["own_socket_fds"] == [], facts


def test_real_bwrap_target_pidfd_getfd_denied(require_bwrap, tmp_path):
    _platform_ready()
    probe = """\
import ctypes, json, os

libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long

def status():
    out = {}
    with open("/proc/self/status") as fh:
        for line in fh:
            key, sep, value = line.partition(":")
            if sep and key in ("Seccomp", "NoNewPrivs", "CapEff"):
                out[key] = value.strip()
    return out

own_pidfd = os.pidfd_open(os.getpid(), 0)
rfd, wfd = os.pipe()
ctypes.set_errno(0)
own_rc = libc.syscall(438, own_pidfd, rfd, 0)
own_errno = ctypes.get_errno() if own_rc < 0 else 0
if own_rc >= 0:
    os.close(own_rc)
os.close(rfd)
os.close(wfd)
os.close(own_pidfd)

relay = os.getppid()
relay_pidfd = os.pidfd_open(relay, 0)
results = {}
for number in range(3, 65):
    ctypes.set_errno(0)
    rc = libc.syscall(438, relay_pidfd, number, 0)
    if rc >= 0:
        os.close(rc)
        results[str(number)] = "opened"
    else:
        results[str(number)] = "errno-%d" % ctypes.get_errno()
os.close(relay_pidfd)
facts = {
    "pid": os.getpid(),
    "uid": os.getuid(),
    "relay_pid": relay,
    "own_rc": own_rc,
    "own_errno": own_errno,
    "results": results,
    "status": status(),
}
os.write(3, ("PQR_PROBE_PAYLOAD_V1:"
             + json.dumps({"outcome": "evidence", "facts": facts})
             + "\\n").encode())
"""
    run = _run_python(tmp_path, probe)
    payload = _expect_payload(run)
    facts = payload["facts"]
    assert facts["relay_pid"] != facts["pid"], facts
    assert facts["uid"] == os.getuid(), facts
    status = facts["status"]
    assert status["Seccomp"] == "2", status
    assert status["NoNewPrivs"] == "1", status
    assert int(status["CapEff"], 16) & (1 << 19) == 0, status
    assert facts["own_errno"] != errno.ENOSYS, facts
    assert facts["own_rc"] >= 0, facts
    results = facts["results"]
    assert set(results) == {str(n) for n in range(3, 65)}
    bad = {k: v for k, v in results.items() if v != "errno-1"}
    assert bad == {}, bad
