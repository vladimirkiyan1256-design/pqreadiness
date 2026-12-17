"""Isolated execution for generated tests (master specification §6.4).

§7.5 generates tests that run project code, so every probe runs in a separate
process with:

* a temporary working directory that is also ``cwd``, ``HOME`` and ``TMPDIR``,
  removed afterwards, so a probe that writes relative paths does not touch the
  scanned tree;
* a scrubbed environment: only ``PATH``, a C locale and the harness variables
  survive, so a token from the shell or the project's own dotenv never reaches
  the probe;
* CPU, address-space, file-size and process limits through ``resource``;
* a wall-clock timeout that kills the whole process group, not just the child;
* sockets and child processes disabled by the preamble before the target
  module is imported, so a probe cannot reach the network or spawn helpers;
* a fixed hash seed and a fixed random seed, and the limits, the probe hash
  and the Python version recorded with the result, so the same tree and the
  same probe give the same verdict and the record proves how it was run.

Limits, stated: the probe runs with the project root on ``sys.path``, so it can
read the scanned tree, and it is not a security boundary against code that
reads absolute paths, loads native code through ``ctypes`` or calls
``os._exit``. It protects the operator from network calls, child processes,
runaway CPU, memory and hangs, not from a hostile repository. When
:func:`available` is false nothing is executed at all: the engine and the CLI
refuse the run instead of running without isolation.
"""
from __future__ import annotations

import hashlib
import json
import os
import platform
import resource
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path

DEFAULT_TIMEOUT = 10.0
DEFAULT_CPU_SECONDS = 5
DEFAULT_MEMORY_MB = 512
DEFAULT_FILE_MB = 8

# Installed before the target module: no sockets, a fixed seed, and a single
# place that writes the machine-readable result.  The preamble names its
# result file through the environment, never through generated code, so a
# probe's own text cannot move it.
PREAMBLE = '''\
import json, os, random, socket, subprocess, sys

class NetworkBlocked(OSError):
    """Raised instead of a connect: the harness runs probes offline."""

class ProcessBlocked(OSError):
    """Raised instead of a fork/exec: probes cannot spawn helpers."""

def _blocked(*args, **kwargs):
    raise NetworkBlocked("network access is disabled by the test harness")

def _process_blocked(*args, **kwargs):
    raise ProcessBlocked("child processes are disabled by the test harness")

socket.socket.connect = _blocked
socket.socket.connect_ex = _blocked
socket.socket.sendto = _blocked
socket.socket.sendmsg = _blocked
socket.socket.bind = _blocked
socket.socket.listen = _blocked
socket.create_connection = _blocked
socket.getaddrinfo = _blocked
socket.gethostbyname = _blocked
socket.gethostbyname_ex = _blocked
subprocess.Popen = _process_blocked
os.system = _process_blocked
os.popen = _process_blocked
for _name in ("fork", "forkpty", "posix_spawn", "posix_spawnp",
              "execv", "execve", "execvp", "execvpe", "spawnv", "spawnve"):
    if hasattr(os, _name):
        setattr(os, _name, _process_blocked)

random.seed(0)
RESULT_PATH = os.environ["PQR_TEST_RESULT"]
PROJECT_ROOT = os.environ["PQR_TEST_ROOT"]
sys.path.insert(0, PROJECT_ROOT)

def finish(outcome, detail="", extra=None):
    payload = {"outcome": outcome, "detail": detail}
    if extra:
        payload.update(extra)
    with open(RESULT_PATH, "w", encoding="utf-8") as handle:
        json.dump(payload, handle)
'''


@dataclass(frozen=True)
class Limits:
    timeout: float = DEFAULT_TIMEOUT
    cpu_seconds: int = DEFAULT_CPU_SECONDS
    memory_mb: int = DEFAULT_MEMORY_MB
    file_mb: int = DEFAULT_FILE_MB

    def to_dict(self) -> dict:
        return {"timeout": self.timeout, "cpu_seconds": self.cpu_seconds,
                "memory_mb": self.memory_mb, "file_mb": self.file_mb}


@dataclass
class Run:
    """What a probe produced, plus the limits it ran under."""

    ok: bool = False
    timed_out: bool = False
    exit_code: int | None = None
    stdout: str = ""
    stderr: str = ""
    result: dict | None = None
    seconds: float = 0.0
    limits: Limits = field(default_factory=Limits)
    error: str = ""
    probe_sha256: str = ""
    isolated: bool = False

    def provenance(self) -> dict:
        """The execution record attached to a verification result (§6.4).

        The verification engine admits a dynamic ``reproduced``/``not-reproduced``
        record only when this block says the probe ran in the isolated harness
        under fixed limits and hashes the exact probe script.
        """
        return {
            "engine": "pqreadiness.harness",
            "isolated": self.isolated,
            "probe_sha256": self.probe_sha256,
            "limits": self.limits.to_dict(),
            "seconds": self.seconds,
            "exit_code": self.exit_code,
            "timed_out": self.timed_out,
            "network": "blocked",
            "python": platform.python_version(),
        }

    @property
    def outcome(self) -> str:
        if self.timed_out:
            return "timeout"
        if self.result:
            return str(self.result.get("outcome") or "error")
        return "error"

    @property
    def detail(self) -> str:
        if self.error:
            return self.error
        if self.result:
            return str(self.result.get("detail") or "")
        tail = self.stderr.strip().splitlines()
        return tail[-1] if tail else ""


def _apply_limits(limits: Limits):  # pragma: no cover - runs in the child
    cpu = max(1, int(limits.cpu_seconds))
    memory = int(limits.memory_mb) * 1024 * 1024
    size = int(limits.file_mb) * 1024 * 1024

    def apply() -> None:
        resource.setrlimit(resource.RLIMIT_CPU, (cpu, cpu))
        resource.setrlimit(resource.RLIMIT_AS, (memory, memory))
        resource.setrlimit(resource.RLIMIT_FSIZE, (size, size))
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        try:
            resource.setrlimit(resource.RLIMIT_NPROC, (0, 0))
        except (ValueError, OSError):
            pass

    return apply


def available() -> bool:
    """The harness needs POSIX resource limits and process groups."""
    return os.name == "posix" and hasattr(resource, "RLIMIT_AS")


def run(script: str, *, root: str | Path, limits: Limits | None = None) -> Run:
    """Run one probe against ``root`` and return its result.

    The probe is ``PREAMBLE`` followed by ``script``; it must report through
    ``finish()``.  A probe that prints instead, crashes or overruns the limits
    yields ``ok=False`` with the reason, never a silent pass.
    """
    limits = limits or Limits()
    root = Path(root).resolve()
    probe_hash = hashlib.sha256(script.encode("utf-8")).hexdigest()
    if not available():  # pragma: no cover - non-POSIX host
        return Run(limits=limits, probe_sha256=probe_hash,
                   error="subprocess execution is not available on this host")
    workdir = Path(tempfile.mkdtemp(prefix="pqreadiness-test-"))
    result_path = workdir / "result.json"
    probe_path = workdir / "probe.py"
    started = time.monotonic()
    try:
        probe_path.write_text(PREAMBLE + "\n" + script, encoding="utf-8")
        env = {
            "PATH": "/usr/local/bin:/usr/bin:/bin",
            "HOME": str(workdir),
            "TMPDIR": str(workdir),
            "LANG": "C.UTF-8",
            "LC_ALL": "C.UTF-8",
            "PYTHONHASHSEED": "0",
            "PYTHONDONTWRITEBYTECODE": "1",
            "PQR_TEST_RESULT": str(result_path),
            "PQR_TEST_ROOT": str(root),
        }
        process = subprocess.Popen(
            [sys.executable, "-s", "-B", str(probe_path)],
            cwd=str(workdir), env=env, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            start_new_session=True, preexec_fn=_apply_limits(limits),
        )
        timed_out = False
        try:
            stdout, stderr = process.communicate(timeout=limits.timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            _kill(process)
            stdout, stderr = process.communicate()
        finished = Run(
            timed_out=timed_out,
            exit_code=process.returncode,
            stdout=stdout.decode("utf-8", "replace")[-4000:],
            stderr=stderr.decode("utf-8", "replace")[-4000:],
            seconds=round(time.monotonic() - started, 3),
            limits=limits,
            probe_sha256=probe_hash,
            isolated=True,
        )
        if result_path.exists():
            try:
                finished.result = json.loads(result_path.read_text(encoding="utf-8"))
            except (OSError, ValueError) as exc:
                finished.error = f"unreadable probe result: {exc}"
        elif not timed_out:
            finished.error = "the probe produced no result"
        finished.ok = (not timed_out and finished.error == ""
                       and finished.outcome in ("reproduced", "not-reproduced"))
        return finished
    except OSError as exc:
        return Run(seconds=round(time.monotonic() - started, 3), limits=limits,
                   probe_sha256=probe_hash, error=f"cannot start the probe: {exc}")
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


def _kill(process: subprocess.Popen) -> None:
    try:
        os.killpg(os.getpgid(process.pid), signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        process.kill()
