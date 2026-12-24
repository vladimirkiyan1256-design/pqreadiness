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


def _run_supervised(tmp_path: Path, body: str, *, preamble: bool = True,
                    env: dict[str, str] | None = None):
    worker = tmp_path / "probe.py"
    worker.write_text((harness.PREAMBLE + "\n" if preamble else "") + body,
                      encoding="utf-8")
    (tmp_path / "_pqr_supervisor.py").write_text(harness._SUPERVISOR,
                                                 encoding="utf-8")
    (tmp_path / "_pqr_launch.py").write_text(harness._LAUNCHER,
                                             encoding="utf-8")
    env = {"PQR_TEST_ROOT": str(tmp_path), "PATH": os.environ["PATH"], **(env or {})}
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


def test_probe_preamble_with_test_limits_runs_under_filter(tmp_path):
    limits = harness.Limits()
    proc = _run_supervised(
        tmp_path, "finish('not-reproduced', 'limits-ok')\n",
        env={"PQR_TEST_LIMITS": json.dumps(limits.to_dict()),
             "PQR_LIMIT_CPU": str(limits.cpu_seconds),
             "PQR_LIMIT_MEM": str(limits.memory_mb),
             "PQR_LIMIT_FILE": str(limits.file_mb),
             "PQR_LIMIT_NPROC": "64"},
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
    if "RLIMIT_NPROC" in limits:
        assert limits["RLIMIT_NPROC"] == [64, 64]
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


def _child_filter_program(machine="x86_64"):
    tree = ast.parse(harness._SUPERVISOR)
    keep = []
    for node in tree.body:
        if isinstance(node, ast.Assign):
            names = [t.id for t in node.targets if isinstance(t, ast.Name)]
            if set(names) & {"DENY", "ALLOW", "BLOCKED", "PRLIMIT64", "ARCH"}:
                keep.append(node)
        elif isinstance(node, ast.FunctionDef) and node.name == "_install_child_filter":
            keep.append(node)
    import ctypes as real_ctypes

    captured = {}

    class FakeLib:
        def prctl(self, op, *args):
            if op == 22:
                captured["program"] = args[1]._obj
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

    scope = {"ctypes": FakeCtypes(), "platform": FakePlatform}
    exec(compile(ast.Module(body=keep, type_ignores=[]),
                 "<supervisor>", "exec"), scope)
    assert scope["_install_child_filter"]() == 0
    return captured["program"]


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
        elif ins.code == 0x06:
            return ins.k
        else:
            raise AssertionError(f"unexpected opcode {ins.code:#x}")
        pc += 1
    raise AssertionError("filter did not terminate")


def test_supervisor_filter_validates_arch_and_rejects_x32_numbers():
    deny, allow = 0x00050001, 0x7FFF0000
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


def test_child_forked_grandchild_also_gets_no_fd3(tmp_path):
    proc = _run_supervised(tmp_path, (
        "import os, sys\n"
        "pid = os.fork()\n"
        "if pid == 0:\n"
        "    try:\n"
        "        os.write(3, b'PQR_PROBE_PAYLOAD_V1:{\"outcome\":\"reproduced\"}\\n')\n"
        "        os._exit(0)\n"
        "    except OSError as exc:\n"
        "        print('CHILD_WRITE_ERR', exc.errno, file=sys.stderr)\n"
        "        os._exit(0)\n"
        "os.waitpid(pid, 0)\n"
        "os.write(int(os.environ['PQR_IPC_FD']),\n"
        "         b'PQR_PROBE_PAYLOAD_V1:{\"outcome\":\"not-reproduced\","
        "\"detail\":\"real\"}\\n')\n"
    ), preamble=False)
    payload = _payload(proc)
    assert payload == {"outcome": "not-reproduced", "detail": "real"}
    assert "CHILD_WRITE_ERR 9" in proc.stderr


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
        "pid = ctypes.CDLL(None).fork()\n"
        "if pid == 0:\n"
        "    try:\n"
        "        os.kill(parent, signal.SIGKILL)\n"
        "        print('fork SIGNAL_OK', file=sys.stderr)\n"
        "    except OSError as exc:\n"
        "        print('fork SIGNAL_ERR', exc.errno, file=sys.stderr)\n"
        "    os._exit(0)\n"
        "if pid > 0:\n"
        "    os.waitpid(pid, 0)\n"
        "finish('not-reproduced', 'real')\n"
    ))
    payload = _payload(proc)
    assert payload == {"outcome": "not-reproduced", "detail": "real"}
    assert "SIGNAL_OK" not in proc.stderr
    assert "kill SIGNAL_ERR 1" in proc.stderr
    assert "stop SIGNAL_ERR 1" in proc.stderr
    assert "fork SIGNAL_ERR 1" in proc.stderr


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
