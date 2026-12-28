"""Adversarial contract for the Python supervisor / untrusted child split."""
from __future__ import annotations

import ast
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from pqreadiness import harness
from pqreadiness.verification import engine as verification_engine

# Unsandboxed runs share the host uid, so RLIMIT_NPROC counts unrelated
# processes too (including zombies under a non-reaping PID 1); at 64 the
# supervisor cannot even spawn its child with EAGAIN.
_SUPERVISED_NPROC = "512"


def _run_supervised(tmp_path: Path, body: str, *, preamble: bool = True,
                    env: dict[str, str] | None = None):
    worker = tmp_path / "probe.py"
    worker.write_text((harness.PREAMBLE + "\n" if preamble else "") + body,
                      encoding="utf-8")
    (tmp_path / "_pqr_supervisor.py").write_text(harness._SUPERVISOR,
                                                 encoding="utf-8")
    (tmp_path / "_pqr_launch.py").write_text(harness._LAUNCHER,
                                             encoding="utf-8")
    env = {"PQR_TEST_ROOT": str(tmp_path), "PATH": os.environ["PATH"],
           "PQR_LIMIT_NPROC": _SUPERVISED_NPROC, **(env or {})}
    return subprocess.run(
        [sys.executable, "-s", "-B", str(tmp_path / "_pqr_launch.py"),
         harness.RELAY_FLAG, sys.executable, "-s", "-B",
         str(tmp_path / "_pqr_supervisor.py"),
         sys.executable, "-s", "-B", str(worker)],
        cwd=tmp_path, capture_output=True, text=True, env=env, timeout=30)


def _payload(proc):
    assert proc.returncode == 0, proc.stderr
    payload, error = harness._parse_payload(proc.stdout.encode("utf-8"))
    assert payload is not None, error
    return payload


def test_supervisor_envelopes_child_payload_and_keeps_stdout_off_protocol(tmp_path):
    proc = _run_supervised(tmp_path, (
        "import sys\n"
        "print('target noise')\n"
        "sys.stdout.write('PQR_PROBE_PAYLOAD_V1:not-a-frame\\n')\n"
        "finish('not-reproduced', 'real outcome')\n"
    ))
    payload = _payload(proc)
    assert payload == {"outcome": "not-reproduced", "detail": "real outcome"}
    assert proc.stdout.count(harness.PAYLOAD_PREFIX) == 1
    assert "target noise" in proc.stderr


def test_child_has_no_protocol_fd3_and_cannot_forge_frame(tmp_path):
    proc = _run_supervised(tmp_path, (
        "import os, sys\n"
        "forged = b'PQR_PROBE_PAYLOAD_V1:{\"outcome\":\"reproduced\"}\\n'\n"
        "try:\n"
        "    os.write(3, forged)\n"
        "    print('WRITE_OK', file=sys.stderr)\n"
        "except OSError as exc:\n"
        "    print('WRITE_ERR', exc.errno, file=sys.stderr)\n"
        "finish('not-reproduced', 'real')\n"
    ))
    payload = _payload(proc)
    assert payload == {"outcome": "not-reproduced", "detail": "real"}
    assert "WRITE_OK" not in proc.stderr
    assert "WRITE_ERR 9" in proc.stderr
    assert proc.stdout.count(harness.PAYLOAD_PREFIX) == 1


def test_child_cannot_open_self_or_supervisor_fd3(tmp_path):
    proc = _run_supervised(tmp_path, (
        "import os, sys\n"
        "for label, path in (('self', '/proc/self/fd/3'),\n"
        "                    ('parent', '/proc/%d/fd/3' % os.getppid())):\n"
        "    try:\n"
        "        open(path, 'wb').write(b'PQR_PROBE_PAYLOAD_V1:{}\\n')\n"
        "        print(label, 'OPEN_OK', file=sys.stderr)\n"
        "    except OSError as exc:\n"
        "        print(label, 'OPEN_ERR', exc.errno, file=sys.stderr)\n"
        "finish('not-reproduced', 'real')\n"
    ))
    payload = _payload(proc)
    assert payload == {"outcome": "not-reproduced", "detail": "real"}
    assert "OPEN_OK" not in proc.stderr
    assert "self OPEN_ERR 2" in proc.stderr
    assert "parent OPEN_ERR 13" in proc.stderr


def test_supervisor_is_non_dumpable_and_target_is_dumpable(tmp_path):
    instrument = tmp_path / "instrument"
    instrument.mkdir()
    (instrument / "sitecustomize.py").write_text(
        "import atexit, ctypes, os, sys\n"
        "def _report():\n"
        "    try:\n"
        "        value = ctypes.CDLL(None, use_errno=True).prctl(3, 0, 0, 0, 0)\n"
        "        line = 'PQR_DUMPABLE %s %d\\n' % (\n"
        "            os.path.basename(sys.argv[0]), value)\n"
        "    except Exception as exc:\n"
        "        line = 'PQR_DUMPABLE_ERR %r\\n' % (exc,)\n"
        "    try:\n"
        "        os.write(2, line.encode())\n"
        "    except OSError:\n"
        "        pass\n"
        "atexit.register(_report)\n",
        encoding="utf-8",
    )
    proc = _run_supervised(tmp_path, (
        "import ctypes, os, sys\n"
        "value = ctypes.CDLL(None, use_errno=True).prctl(3, 0, 0, 0, 0)\n"
        "print('TARGET_DUMPABLE', value, file=sys.stderr)\n"
        "for label, path in (('supervisor-fd3', '/proc/%d/fd/3' % os.getppid()),\n"
        "                    ('supervisor-mem', '/proc/%d/mem' % os.getppid()),\n"
        "                    ('self-mem', '/proc/self/mem')):\n"
        "    try:\n"
        "        fd = os.open(path, os.O_RDONLY)\n"
        "        os.close(fd)\n"
        "        print(label, 'OPEN_OK', file=sys.stderr)\n"
        "    except OSError as exc:\n"
        "        print(label, 'OPEN_ERR', exc.errno, file=sys.stderr)\n"
        "finish('not-reproduced', 'real')\n"
    ), env={"PYTHONPATH": str(instrument)})
    payload = _payload(proc)
    assert payload == {"outcome": "not-reproduced", "detail": "real"}
    assert "TARGET_DUMPABLE 1" in proc.stderr
    assert "supervisor-fd3 OPEN_ERR 13" in proc.stderr
    assert "supervisor-mem OPEN_ERR 13" in proc.stderr
    assert "self-mem OPEN_OK" in proc.stderr
    reports = {}
    for line in proc.stderr.splitlines():
        if line.startswith("PQR_DUMPABLE "):
            _, script, value = line.split()
            reports[script] = int(value)
    assert reports.get("probe.py") == 1
    assert reports.get("_pqr_supervisor.py") == 0


_FAKE_CTYPES = '''\
import os, sys

ROLE = "supervisor" if os.path.basename(sys.argv[0]) == "_pqr_supervisor.py" else "relay"
LOG = os.environ.get("PQR_TEST_FAKE_CTYPES_LOG")

def _log(line):
    if LOG:
        with open(LOG, "a", encoding="utf-8") as handle:
            handle.write(ROLE + " " + line + "\\n")

class _Lib:
    def prctl(self, *args):
        _log("prctl " + " ".join(str(arg) for arg in args))
        if ROLE == "supervisor":
            return int(os.environ.get("PQR_TEST_FAKE_PRCTL_RESULT", "-1"))
        return 0

def CDLL(name, *args, **kwargs):
    _log("CDLL use_errno=%r" % kwargs.get("use_errno"))
    if kwargs.get("use_errno") is not True:
        raise OSError("fake ctypes requires use_errno=True")
    return _Lib()

def set_errno(value):
    _log("set_errno %d" % value)

def get_errno():
    _log("get_errno")
    if ROLE == "supervisor":
        return int(os.environ.get("PQR_TEST_FAKE_ERRNO", "13"))
    return 0
'''


@pytest.mark.parametrize("prctl_result, errno", [(-1, 13), (1, 22)])
def test_supervisor_hardening_failure_emits_error_and_never_starts_worker(
        tmp_path, prctl_result, errno):
    fake = tmp_path / "fake"
    fake.mkdir()
    (fake / "ctypes.py").write_text(_FAKE_CTYPES, encoding="utf-8")
    log = tmp_path / "ctypes.log"
    proc = _run_supervised(
        tmp_path,
        "import os\n"
        "with open(os.path.join(os.environ['PQR_TEST_ROOT'], 'worker.started'), 'w') as handle:\n"
        "    handle.write('started')\n"
        "print('WORKER_STARTED', flush=True)\n",
        preamble=False,
        env={"PYTHONPATH": str(fake),
             "PQR_TEST_FAKE_PRCTL_RESULT": str(prctl_result),
             "PQR_TEST_FAKE_ERRNO": str(errno),
             "PQR_TEST_FAKE_CTYPES_LOG": str(log)})
    assert proc.returncode == 0
    payload = _payload(proc)
    assert payload["outcome"] == "error"
    assert payload["supervisor"] is True
    assert harness._supervisor_failure(payload) is True
    assert "supervisor: cannot become non-dumpable" in payload["detail"]
    assert "PR_SET_DUMPABLE failed" in payload["detail"]
    assert f"Errno {errno}" in payload["detail"]
    assert os.strerror(errno) in payload["detail"]
    assert proc.stdout.count(harness.PAYLOAD_PREFIX) == 1
    assert "WORKER_STARTED" not in proc.stderr
    assert not (tmp_path / "worker.started").exists()
    calls = log.read_text(encoding="utf-8").splitlines()
    assert "supervisor CDLL use_errno=True" in calls
    assert "supervisor set_errno 0" in calls
    assert "supervisor prctl 4 0 0 0 0" in calls
    assert "supervisor get_errno" in calls


def test_supervisor_hardening_blocks_fd_open_while_own_fd_open_is_allowed(tmp_path):
    proc = _run_supervised(tmp_path, (
        "import os, sys\n"
        "try:\n"
        "    os.fork()\n"
        "    print('FORK_OK', file=sys.stderr)\n"
        "except OSError as exc:\n"
        "    print('FORK_ERR', exc.errno, file=sys.stderr)\n"
        "r, w = os.pipe()\n"
        "try:\n"
        "    fd = os.open('/proc/self/fd/%d' % w, os.O_WRONLY)\n"
        "    os.close(fd)\n"
        "    print('OWN_FD_OPEN_OK', file=sys.stderr)\n"
        "except OSError as exc:\n"
        "    print('OWN_FD_OPEN_ERR', exc.errno, file=sys.stderr)\n"
        "try:\n"
        "    fd = os.open('/proc/%d/fd/3' % os.getppid(), os.O_WRONLY)\n"
        "    os.close(fd)\n"
        "    print('SUPERVISOR_FD_OPEN_OK', file=sys.stderr)\n"
        "except OSError as exc:\n"
        "    print('SUPERVISOR_FD_OPEN_ERR', exc.errno, file=sys.stderr)\n"
        "finally:\n"
        "    os.close(r)\n"
        "    os.close(w)\n"
        "os.write(int(os.environ['PQR_IPC_FD']),\n"
        "         b'PQR_PROBE_PAYLOAD_V1:{\"outcome\":\"not-reproduced\","
        "\"detail\":\"real\"}\\n')\n"
    ), preamble=False)
    payload = _payload(proc)
    assert payload == {"outcome": "not-reproduced", "detail": "real"}
    assert "FORK_OK" not in proc.stderr
    assert "FORK_ERR 1" in proc.stderr
    assert "OWN_FD_OPEN_OK" in proc.stderr
    assert "OWN_FD_OPEN_ERR" not in proc.stderr
    assert "SUPERVISOR_FD_OPEN_OK" not in proc.stderr
    assert "SUPERVISOR_FD_OPEN_ERR 13" in proc.stderr


def test_child_cannot_change_supervisor_resource_limits(tmp_path):
    proc = _run_supervised(tmp_path, (
        "import os, resource, sys\n"
        "try:\n"
        "    resource.prlimit(os.getppid(), resource.RLIMIT_CPU, (1, 1))\n"
        "    print('PRLIMIT_OK', file=sys.stderr)\n"
        "except OSError as exc:\n"
        "    print('PRLIMIT_ERR', exc.errno, file=sys.stderr)\n"
        "finish('not-reproduced', 'real')\n"
    ))
    payload = _payload(proc)
    assert payload == {"outcome": "not-reproduced", "detail": "real"}
    assert "PRLIMIT_OK" not in proc.stderr
    assert "PRLIMIT_ERR 1" in proc.stderr


def test_child_can_still_set_its_own_resource_limits(tmp_path):
    proc = _run_supervised(tmp_path, (
        "import resource, sys\n"
        "resource.setrlimit(resource.RLIMIT_CPU, (5, 5))\n"
        "print('SETRLIMIT_OK', file=sys.stderr)\n"
        "finish('not-reproduced', 'real')\n"
    ))
    payload = _payload(proc)
    assert payload == {"outcome": "not-reproduced", "detail": "real"}
    assert "SETRLIMIT_OK" in proc.stderr


def test_child_prlimit_is_limited_to_own_cpu_resource(tmp_path):
    proc = _run_supervised(tmp_path, (
        "import os, resource, sys\n"
        "def attempt(label, fn):\n"
        "    try:\n"
        "        fn()\n"
        "        print('RES', label, 'OK', file=sys.stderr)\n"
        "    except OSError as exc:\n"
        "        print('RES', label, 'ERR', exc.errno, file=sys.stderr)\n"
        "attempt('cpu_0', lambda: resource.prlimit(0, resource.RLIMIT_CPU, (5, 5)))\n"
        "attempt('as_0', lambda: resource.prlimit(\n"
        "    0, resource.RLIMIT_AS, (100 * 1024 * 1024, 100 * 1024 * 1024)))\n"
        "attempt('nofile_0', lambda: resource.prlimit(\n"
        "    0, resource.RLIMIT_NOFILE, (64, 64)))\n"
        "attempt('fsize_0', lambda: resource.prlimit(\n"
        "    0, resource.RLIMIT_FSIZE, (1024 * 1024, 1024 * 1024)))\n"
        "attempt('core_0', lambda: resource.prlimit(0, resource.RLIMIT_CORE, (0, 0)))\n"
        "attempt('self_pid', lambda: resource.prlimit(\n"
        "    os.getpid(), resource.RLIMIT_CPU, (5, 5)))\n"
        "attempt('parent_pid', lambda: resource.prlimit(\n"
        "    os.getppid(), resource.RLIMIT_CPU, (1, 1)))\n"
        "finish('not-reproduced', 'real')\n"
    ))
    assert _payload(proc) == {"outcome": "not-reproduced", "detail": "real"}
    assert "RES cpu_0 OK" in proc.stderr
    for label in ("as_0", "nofile_0", "fsize_0", "core_0",
                  "self_pid", "parent_pid"):
        assert f"RES {label} ERR 1" in proc.stderr
        assert f"RES {label} OK" not in proc.stderr


def test_child_raw_setrlimit_is_limited_to_cpu_resource(tmp_path):
    proc = _run_supervised(tmp_path, (
        "import ctypes, errno, json, os, resource, sys\n"
        "class Rlimit(ctypes.Structure):\n"
        "    _fields_ = [('cur', ctypes.c_ulonglong), ('max', ctypes.c_ulonglong)]\n"
        "libc = ctypes.CDLL(None, use_errno=True)\n"
        "libc.syscall.restype = ctypes.c_long\n"
        "number = 160 if os.uname().machine == 'x86_64' else 164\n"
        "def raw(res):\n"
        "    cur, hard = resource.getrlimit(res)\n"
        "    lim = Rlimit(cur, hard)\n"
        "    ctypes.set_errno(0)\n"
        "    rc = libc.syscall(ctypes.c_long(number), ctypes.c_long(res),\n"
        "                      ctypes.byref(lim))\n"
        "    return [int(rc), int(ctypes.get_errno()) if rc < 0 else 0]\n"
        "out = {'cpu': raw(resource.RLIMIT_CPU), 'as': raw(resource.RLIMIT_AS),\n"
        "       'fsize': raw(resource.RLIMIT_FSIZE), 'core': raw(resource.RLIMIT_CORE),\n"
        "       'nproc': raw(resource.RLIMIT_NPROC), 'nofile': raw(resource.RLIMIT_NOFILE)}\n"
        "print('RAW_SETRLIMIT ' + json.dumps(out), file=sys.stderr)\n"
        "resource.setrlimit(resource.RLIMIT_CPU, (5, 5))\n"
        "print('SETRLIMIT_OK', file=sys.stderr)\n"
        "finish('not-reproduced', 'real')\n"
    ))
    assert _payload(proc) == {"outcome": "not-reproduced", "detail": "real"}
    line = next(line for line in proc.stderr.splitlines()
                if line.startswith("RAW_SETRLIMIT "))
    observed = json.loads(line[len("RAW_SETRLIMIT "):])
    assert observed["cpu"] == [0, 0]
    for name in ("as", "fsize", "core", "nproc", "nofile"):
        assert observed[name] == [-1, 1], (name, observed[name])
    assert "SETRLIMIT_OK" in proc.stderr


def test_probe_preamble_with_test_limits_runs_under_filter(tmp_path):
    limits = harness.Limits()
    proc = _run_supervised(
        tmp_path, "finish('not-reproduced', 'limits-ok')\n",
        env={"PQR_TEST_LIMITS": json.dumps(limits.to_dict()),
             "PQR_LIMIT_CPU": str(limits.cpu_seconds),
             "PQR_LIMIT_MEM": str(limits.memory_mb),
             "PQR_LIMIT_FILE": str(limits.file_mb),
             "PQR_LIMIT_NPROC": _SUPERVISED_NPROC},
    )
    assert _payload(proc) == {"outcome": "not-reproduced", "detail": "limits-ok"}


def test_child_sees_launcher_hard_limits_and_cannot_raise_them(tmp_path):
    proc = _run_supervised(tmp_path, (
        "import json, resource, sys\n"
        "names = ('RLIMIT_CPU', 'RLIMIT_AS', 'RLIMIT_FSIZE', 'RLIMIT_CORE', 'RLIMIT_NPROC')\n"
        "limits = {n: list(resource.getrlimit(getattr(resource, n)))\n"
        "          for n in names if hasattr(resource, n)}\n"
        "print('RLIMITS ' + json.dumps(limits), file=sys.stderr)\n"
        "raised = {}\n"
        "for n in names:\n"
        "    if not hasattr(resource, n):\n"
        "        continue\n"
        "    r = getattr(resource, n)\n"
        "    soft, hard = resource.getrlimit(r)\n"
        "    try:\n"
        "        resource.setrlimit(r, (soft, hard + 1))\n"
        "        raised[n] = 'RAISED'\n"
        "    except (ValueError, OSError) as exc:\n"
        "        raised[n] = type(exc).__name__\n"
        "print('RAISE ' + json.dumps(raised), file=sys.stderr)\n"
        "try:\n"
        "    resource.prlimit(0, resource.RLIMIT_CPU, (6, 6))\n"
        "    print('PRLIMIT_CPU_RAISE RAISED', file=sys.stderr)\n"
        "except OSError as exc:\n"
        "    print('PRLIMIT_CPU_RAISE ERR', exc.errno, file=sys.stderr)\n"
        "finish('not-reproduced', 'real')\n"
    ))
    assert _payload(proc) == {"outcome": "not-reproduced", "detail": "real"}
    limits = {}
    for line in proc.stderr.splitlines():
        if line.startswith("RLIMITS "):
            limits = json.loads(line[len("RLIMITS "):])
            break
    mem = 512 * 1024 * 1024
    fsize = 8 * 1024 * 1024
    assert limits["RLIMIT_CPU"] == [5, 5]
    assert limits["RLIMIT_AS"] == [mem, mem]
    assert limits["RLIMIT_FSIZE"] == [fsize, fsize]
    assert limits["RLIMIT_CORE"] == [0, 0]
    assert limits["RLIMIT_NPROC"] == [512, 512]
    raise_line = next(line for line in proc.stderr.splitlines()
                      if line.startswith("RAISE "))
    raised = json.loads(raise_line[len("RAISE "):])
    assert raised and set(raised.values()) == {"ValueError"}
    assert "PRLIMIT_CPU_RAISE ERR 1" in proc.stderr


def _launcher_apply_limits(resource_stub, monkeypatch):
    tree = ast.parse(harness._LAUNCHER)
    functions = [node for node in tree.body
                 if isinstance(node, ast.FunctionDef)
                 and node.name in ("_limits", "_apply_limits")]
    monkeypatch.setenv("PQR_LIMIT_CPU", "5")
    monkeypatch.setenv("PQR_LIMIT_MEM", "1")
    monkeypatch.setenv("PQR_LIMIT_FILE", "1")
    monkeypatch.setenv("PQR_LIMIT_NPROC", "1")
    scope = {"os": os, "resource": resource_stub}
    exec(compile(ast.Module(body=functions, type_ignores=[]),
                 "<launcher>", "exec"), scope)
    return scope["_apply_limits"]


def test_launcher_refuses_to_start_when_a_limit_cannot_be_applied(monkeypatch):
    class Refusing:
        RLIMIT_CPU = "cpu"
        RLIMIT_AS = "as"
        RLIMIT_FSIZE = "fsize"
        RLIMIT_CORE = "core"
        RLIMIT_NPROC = "nproc"
        RLIM_INFINITY = -1

        def __init__(self, current):
            self.current = current

        def setrlimit(self, limit, pair):
            if limit == "cpu":
                raise OSError(1, "not permitted")

        def getrlimit(self, limit):
            if self.current is None:
                raise OSError(22, "invalid")
            return self.current

    apply = _launcher_apply_limits(Refusing((10, 10)), monkeypatch)
    with pytest.raises(OSError, match="cannot apply RLIMIT_CPU limit 5"):
        apply()

    apply = _launcher_apply_limits(Refusing(None), monkeypatch)
    with pytest.raises(OSError, match="cannot apply RLIMIT_CPU limit 5"):
        apply()

    apply = _launcher_apply_limits(Refusing((3, 3)), monkeypatch)
    apply()


def test_launcher_refuses_missing_resource_limit(monkeypatch):
    class MissingCore:
        RLIMIT_CPU = "cpu"
        RLIMIT_AS = "as"
        RLIMIT_FSIZE = "fsize"
        RLIMIT_NPROC = "nproc"
        RLIM_INFINITY = -1

        def setrlimit(self, limit, pair):
            pass

        def getrlimit(self, limit):
            return (1, 1)

    apply = _launcher_apply_limits(MissingCore(), monkeypatch)
    with pytest.raises(OSError, match="cannot apply RLIMIT_CORE limit 0: unsupported limit"):
        apply()


def test_launcher_process_refuses_when_non_cpu_limit_cannot_be_applied(tmp_path):
    fake = tmp_path / "fake"
    fake.mkdir()
    (fake / "resource.py").write_text(
        "RLIMIT_CPU = 0\n"
        "RLIMIT_AS = 9\n"
        "RLIMIT_FSIZE = 1\n"
        "RLIMIT_CORE = 4\n"
        "RLIMIT_NPROC = 6\n"
        "RLIM_INFINITY = -1\n"
        "def setrlimit(limit, pair):\n"
        "    if limit == RLIMIT_AS:\n"
        "        raise OSError(1, 'not permitted')\n"
        "def getrlimit(limit):\n"
        "    return (RLIM_INFINITY, RLIM_INFINITY)\n",
        encoding="utf-8")
    launcher = tmp_path / "_pqr_launch.py"
    launcher.write_text(harness._LAUNCHER, encoding="utf-8")
    env = {"PQR_LIMIT_CPU": "5", "PQR_LIMIT_MEM": "1", "PQR_LIMIT_FILE": "1",
           "PQR_LIMIT_NPROC": "1", "PQR_TEST_ROOT": str(tmp_path),
           "PATH": os.environ["PATH"], "PYTHONPATH": str(fake)}
    proc = subprocess.run(
        [sys.executable, "-s", "-B", str(launcher), "--pqr-exec",
         sys.executable, "-c", "print('WORKER_STARTED')"],
        cwd=tmp_path, capture_output=True, text=True, env=env, timeout=30)
    assert proc.returncode != 0
    assert "cannot apply RLIMIT_AS limit 1048576" in proc.stderr
    assert "WORKER_STARTED" not in proc.stdout


def test_probe_relay_refuses_to_start_when_it_cannot_become_non_dumpable(monkeypatch):
    tree = ast.parse(harness._LAUNCHER)
    functions = [node for node in tree.body
                 if isinstance(node, ast.FunctionDef)
                 and node.name in ("_harden", "_fail")]

    class FakeCtypes:
        @staticmethod
        def CDLL(*args, **kwargs):
            class Lib:
                def prctl(self, *a):
                    return -1
            return Lib()

        @staticmethod
        def get_errno():
            return 1

    written = []

    class FakeOs:
        @staticmethod
        def write(fd, data):
            written.append((fd, data))

    monkeypatch.setitem(sys.modules, "ctypes", FakeCtypes)
    scope = {"os": FakeOs}
    exec(compile(ast.Module(body=functions, type_ignores=[]),
                 "<launcher>", "exec"), scope)
    with pytest.raises(SystemExit) as exc:
        scope["_harden"]()
    assert exc.value.code == 1
    assert any(b"cannot harden probe relay" in data for _fd, data in written)


def _child_filter_program(machine="x86_64", deny_exec=False):
    import ctypes as real_ctypes
    import os as real_os

    captured = {}

    class FakeLib:
        def prctl(self, op, *args):
            return 0

        def syscall(self, number, op, flags, program):
            captured["syscall"] = (number, op, flags)
            captured["program"] = program._obj
            return 0

    class FakeCtypes:
        def __getattr__(self, name):
            if name == "CDLL":
                return lambda *a, **k: FakeLib()
            return getattr(real_ctypes, name)

    class FakePlatform:
        @staticmethod
        def machine():
            return machine

    scope = {"ctypes": FakeCtypes(), "platform": FakePlatform, "os": real_os}
    exec(compile(harness._SECCOMP_SOURCE, "<seccomp>", "exec"), scope)
    assert scope["install_process_filter"](deny_exec) == 0
    seccomp_nr, mode, flags = captured["syscall"]
    expected = (317, 1, 1) if machine == "x86_64" else (277, 1, 1)
    assert (seccomp_nr, mode, flags) == expected
    return captured["program"]


def _supervisor_constant(name):
    for node in ast.parse(harness._SUPERVISOR).body:
        if isinstance(node, ast.Assign) and any(
            isinstance(target, ast.Name) and target.id == name for target in node.targets
        ):
            return ast.literal_eval(node.value)
    raise AssertionError(f"supervisor constant {name} not found")


def _run_filter(program, arch, nr, args=()):
    values = list(args) + [0] * (6 - len(args))
    accumulator = 0
    pc = 0
    for _ in range(10000):
        ins = program.filter[pc]
        if ins.code == 0x20:
            if ins.k == 0:
                accumulator = nr
            elif ins.k == 4:
                accumulator = arch
            else:
                word = (ins.k - 16) // 4
                accumulator = (values[word // 2] >> (32 * (word % 2))) & 0xFFFFFFFF
        elif ins.code == 0x15:
            pc += 1 + (ins.jt if accumulator == ins.k else ins.jf)
            continue
        elif ins.code == 0x35:
            pc += 1 + (ins.jt if accumulator >= ins.k else ins.jf)
            continue
        elif ins.code == 0x45:
            pc += 1 + (ins.jt if (accumulator & ins.k) != 0 else ins.jf)
            continue
        elif ins.code == 0x06:
            return ins.k
        else:
            raise AssertionError(f"unexpected opcode {ins.code:#x}")
        pc += 1
    raise AssertionError("filter did not terminate")


def test_supervisor_filter_validates_arch_and_rejects_x32_numbers():
    deny, allow = 0x00050001, _supervisor_constant("ALLOW")
    program = _child_filter_program("x86_64")
    native, compat = 0xC000003E, 0x40000003
    assert _run_filter(program, compat, 302, (0, 0, 0)) == deny
    assert _run_filter(program, compat, 62) == deny
    assert _run_filter(program, compat, 0) == deny
    assert _run_filter(program, native, 302 | 0x40000000, (0, 0, 0)) == deny
    assert _run_filter(program, native, 302, (0, 0, 0)) == allow
    assert _run_filter(program, native, 302, (0, 7, 0)) == allow
    assert _run_filter(program, native, 302, (0, 7, 0x1000)) == deny
    assert _run_filter(program, native, 302, (1, 0, 0)) == deny
    assert _run_filter(program, native, 62, ()) == deny
    assert _run_filter(program, native, 39, ()) == allow

    arm = _child_filter_program("aarch64")
    assert _run_filter(arm, 0xC00000B7, 261, (0, 0, 0)) == allow
    assert _run_filter(arm, 0x40000028, 261, (0, 0, 0)) == deny
    assert _run_filter(arm, 0xC00000B7, 129, ()) == deny


def test_supervisor_filter_denies_nonzero_new_limit_low_word():
    deny = 0x00050001
    program = _child_filter_program("x86_64")
    assert _run_filter(program, 0xC000003E, 302, (0, 7, 1)) == deny
    assert _run_filter(program, 0xC000003E, 302, (0, 7, 0xFFFFFFFF)) == deny
    arm = _child_filter_program("aarch64")
    assert _run_filter(arm, 0xC00000B7, 261, (0, 7, 1)) == deny
    assert _run_filter(arm, 0xC00000B7, 261, (0, 7, 0xFFFFFFFF)) == deny


def test_supervisor_filter_denies_nonzero_new_limit_high_word():
    deny = 0x00050001
    program = _child_filter_program("x86_64")
    assert _run_filter(program, 0xC000003E, 302, (0, 7, 1 << 32)) == deny
    assert _run_filter(program, 0xC000003E, 302, (0, 7, 0xFFFFFFFF << 32)) == deny
    arm = _child_filter_program("aarch64")
    assert _run_filter(arm, 0xC00000B7, 261, (0, 7, 1 << 32)) == deny
    assert _run_filter(arm, 0xC00000B7, 261, (0, 7, 0xFFFFFFFF << 32)) == deny


def test_supervisor_filter_allows_null_new_limit_read_only_query():
    allow = _supervisor_constant("ALLOW")
    program = _child_filter_program("x86_64")
    for resource in (0, 1, 7, 9):
        assert _run_filter(program, 0xC000003E, 302, (0, resource, 0)) == allow
    arm = _child_filter_program("aarch64")
    for resource in (0, 1, 7, 9):
        assert _run_filter(arm, 0xC00000B7, 261, (0, resource, 0)) == allow


def test_forged_supervisor_marker_is_stripped_from_child_payload(tmp_path):
    true_dir = tmp_path / "true"
    true_dir.mkdir()
    proc = _run_supervised(true_dir, (
        "import json, os\n"
        "frame = {'outcome': 'error', 'supervisor': True, 'detail': 'forged detail'}\n"
        "os.write(int(os.environ['PQR_IPC_FD']),\n"
        "         b'PQR_PROBE_PAYLOAD_V1:' + json.dumps(frame).encode() + b'\\n')\n"
    ))
    payload = _payload(proc)
    assert payload == {"outcome": "error", "detail": "forged detail"}
    assert "supervisor" not in payload
    assert harness._supervisor_failure(payload) is False
    assert proc.stdout.count(harness.PAYLOAD_PREFIX) == 1

    false_dir = tmp_path / "false"
    false_dir.mkdir()
    proc = _run_supervised(false_dir, (
        "import json, os\n"
        "frame = {'outcome': 'not-reproduced', 'detail': 'real', 'supervisor': False}\n"
        "os.write(int(os.environ['PQR_IPC_FD']),\n"
        "         b'PQR_PROBE_PAYLOAD_V1:' + json.dumps(frame).encode() + b'\\n')\n"
    ))
    payload = _payload(proc)
    assert payload == {"outcome": "not-reproduced", "detail": "real"}
    assert "supervisor" not in payload

    odd_dir = tmp_path / "odd"
    odd_dir.mkdir()
    proc = _run_supervised(odd_dir, (
        "import json, os\n"
        "frame = {'outcome': 'not-reproduced', 'detail': 'real',\n"
        "         'supervisor': 'yes', 'nested': {'supervisor': True}}\n"
        "os.write(int(os.environ['PQR_IPC_FD']),\n"
        "         b'PQR_PROBE_PAYLOAD_V1:' + json.dumps(frame).encode() + b'\\n')\n"
    ))
    payload = _payload(proc)
    assert payload == {"outcome": "not-reproduced", "detail": "real",
                       "nested": {"supervisor": True}}
    assert "supervisor" not in payload
    assert harness._supervisor_failure(payload) is False


def test_supervisor_error_envelope_is_marked_and_distinguishable(tmp_path):
    proc = _run_supervised(tmp_path, "import os\nos._exit(0)\n")
    payload = _payload(proc)
    assert payload == {
        "outcome": "error", "supervisor": True,
        "detail": "no result: untrusted child produced no payload",
    }
    assert harness._supervisor_failure(payload) is True


def test_child_fork_is_blocked_so_no_grandchild_can_write_fd3(tmp_path):
    proc = _run_supervised(tmp_path, (
        "import os, sys\n"
        "try:\n"
        "    pid = os.fork()\n"
        "    print('FORK_OK', pid, file=sys.stderr)\n"
        "except OSError as exc:\n"
        "    print('FORK_ERR', exc.errno, file=sys.stderr)\n"
        "os.write(int(os.environ['PQR_IPC_FD']),\n"
        "         b'PQR_PROBE_PAYLOAD_V1:{\"outcome\":\"not-reproduced\","
        "\"detail\":\"real\"}\\n')\n"
    ), preamble=False)
    payload = _payload(proc)
    assert payload == {"outcome": "not-reproduced", "detail": "real"}
    assert "FORK_OK" not in proc.stderr
    assert "FORK_ERR 1" in proc.stderr


def test_missing_child_payload_yields_error_frame_without_observations(tmp_path):
    proc = _run_supervised(tmp_path, "import os\nos._exit(0)\n")
    payload = _payload(proc)
    assert payload["outcome"] == "error"
    assert "no payload" in payload["detail"]
    assert "calls" not in payload and "evidence" not in payload


def test_duplicate_ipc_frames_are_rejected_without_observations(tmp_path):
    proc = _run_supervised(tmp_path, (
        "import os\n"
        "fd = int(os.environ['PQR_IPC_FD'])\n"
        "os.write(fd, b'PQR_PROBE_PAYLOAD_V1:{\"outcome\":\"reproduced\"}\\n')\n"
        "finish('not-reproduced', 'real')\n"
    ))
    payload = _payload(proc)
    assert payload["outcome"] == "error"
    assert "extra lines" in payload["detail"]
    assert "calls" not in payload and "evidence" not in payload


def test_crash_after_payload_discards_child_observation(tmp_path):
    proc = _run_supervised(tmp_path, (
        "import os\n"
        "finish('reproduced', 'should not count')\n"
        "os._exit(3)\n"
    ))
    payload = _payload(proc)
    assert payload["outcome"] == "error"
    assert "exited with code 3" in payload["detail"]
    assert "should not count" not in json.dumps(payload)


def test_malformed_and_oversized_ipc_are_rejected(tmp_path):
    bad = _run_supervised(tmp_path, (
        "import os\n"
        "fd = int(os.environ['PQR_IPC_FD'])\n"
        "os.write(fd, b'PQR_PROBE_PAYLOAD_V1:{bad}\\n')\n"
    ))
    payload = _payload(bad)
    assert payload["outcome"] == "error"
    assert "invalid untrusted child payload" in payload["detail"]

    big_dir = tmp_path / "big"
    big_dir.mkdir()
    big = _run_supervised(big_dir, (
        "import os\n"
        "fd = int(os.environ['PQR_IPC_FD'])\n"
        "chunk = b'x' * 65536\n"
        "for _ in range(20):\n"
        "    os.write(fd, chunk)\n"
    ) )
    payload = _payload(big)
    assert payload["outcome"] == "error"
    assert "exceeds" in payload["detail"]


def test_child_cannot_signal_kill_or_stop_supervisor(tmp_path):
    proc = _run_supervised(tmp_path, (
        "import ctypes, os, signal, sys\n"
        "parent = os.getppid()\n"
        "for label, sig in (('kill', signal.SIGKILL),\n"
        "                   ('stop', signal.SIGSTOP)):\n"
        "    try:\n"
        "        os.kill(parent, sig)\n"
        "        print(label, 'SIGNAL_OK', file=sys.stderr)\n"
        "    except OSError as exc:\n"
        "        print(label, 'SIGNAL_ERR', exc.errno, file=sys.stderr)\n"
        "libc = ctypes.CDLL(None, use_errno=True)\n"
        "pid = libc.fork()\n"
        "if pid == 0:\n"
        "    try:\n"
        "        os.kill(parent, signal.SIGKILL)\n"
        "        print('fork SIGNAL_OK', file=sys.stderr)\n"
        "    except OSError as exc:\n"
        "        print('fork SIGNAL_ERR', exc.errno, file=sys.stderr)\n"
        "    os._exit(0)\n"
        "if pid > 0:\n"
        "    os.waitpid(pid, 0)\n"
        "if pid < 0:\n"
        "    print('fork FORK_ERR', ctypes.get_errno(), file=sys.stderr)\n"
        "finish('not-reproduced', 'real')\n"
    ))
    payload = _payload(proc)
    assert payload == {"outcome": "not-reproduced", "detail": "real"}
    assert "SIGNAL_OK" not in proc.stderr
    assert "kill SIGNAL_ERR 1" in proc.stderr
    assert "stop SIGNAL_ERR 1" in proc.stderr
    assert "fork FORK_ERR 1" in proc.stderr


def test_forged_child_outcome_is_not_promoted_to_confirmed(tmp_path):
    proc = _run_supervised(tmp_path, (
        "import os\n"
        "fd = int(os.environ['PQR_IPC_FD'])\n"
        "os.write(fd, b'PQR_PROBE_PAYLOAD_V1:{\"outcome\":\"reproduced\","
        "\"detail\":\"FORGED\"}\\n')\n"
    ))
    payload = _payload(proc)
    run = harness.Run(isolated=True, sandbox=harness.SANDBOX, exit_code=0,
                      result=payload)
    outcome, _detail, assessed = verification_engine.probe_assessment(
        run, "defect")
    assert outcome == "inconclusive"
    assert assessed.get("advisory") is True
    assert assessed.get("observations_trusted") is False
