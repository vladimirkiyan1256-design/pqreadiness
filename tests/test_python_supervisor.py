"""Adversarial contract for the Python supervisor / untrusted child split."""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

from pqreadiness import harness
from pqreadiness.verification import engine as verification_engine


def _run_supervised(tmp_path: Path, body: str, *, preamble: bool = True):
    worker = tmp_path / "probe.py"
    worker.write_text((harness.PREAMBLE + "\n" if preamble else "") + body,
                      encoding="utf-8")
    (tmp_path / "_pqr_supervisor.py").write_text(harness._SUPERVISOR,
                                                 encoding="utf-8")
    (tmp_path / "_pqr_launch.py").write_text(harness._LAUNCHER,
                                             encoding="utf-8")
    env = {"PQR_TEST_ROOT": str(tmp_path), "PATH": os.environ["PATH"]}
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
