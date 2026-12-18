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

* a minimal read-only filesystem: only the Python runtime, system libraries
  and the probe root are mounted, so home directories, SSH keys, credentials
  and the rest of the host stay invisible to the probe;
* a private network, PID, IPC and UTS namespace, and ``/tmp`` hidden behind a
  private tmpfs with only the probe workdir bind-mounted.
  When no working OS sandbox is present,
:func:`available` is false and nothing is executed at all: the engine and the
CLI refuse the run instead of running project code in a plain subprocess.

The execution record is signed with a per-process key, so a caller cannot
forge a ``reproduced`` record by constructing a provenance dictionary.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import platform
import resource
import secrets
import shutil
import signal
import site
import subprocess
import sysconfig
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
import resource as _resource
if os.environ.get("PQR_TEST_LIMITS"):
    _limits = json.loads(os.environ["PQR_TEST_LIMITS"])
    _cpu = max(1, int(_limits["cpu_seconds"]))
    _resource.setrlimit(_resource.RLIMIT_CPU, (_cpu, _cpu))
    _mem = int(_limits["memory_mb"]) * 1024 * 1024
    _resource.setrlimit(_resource.RLIMIT_AS, (_mem, _mem))
    _file = int(_limits["file_mb"]) * 1024 * 1024
    _resource.setrlimit(_resource.RLIMIT_FSIZE, (_file, _file))
    _resource.setrlimit(_resource.RLIMIT_CORE, (0, 0))
    try:
        _resource.setrlimit(_resource.RLIMIT_NPROC, (0, 0))
    except (ValueError, OSError):
        pass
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
    sandbox: str = ""
    unsupported: str = ""

    def provenance(self) -> dict:
        """The execution record attached to a verification result (§6.4).

        The verification engine admits a dynamic ``reproduced``/``not-reproduced``
        record only when this block says the probe ran in the isolated harness
        under fixed limits, hashes the exact probe script and carries a valid
        signature made by the harness in this process.
        """
        payload = {
            "engine": "pqreadiness.harness",
            "isolated": self.isolated,
            "probe_sha256": self.probe_sha256,
            "limits": self.limits.to_dict(),
            "seconds": self.seconds,
            "exit_code": self.exit_code,
            "timed_out": self.timed_out,
            "network": "blocked" if self.isolated else "none",
            "sandbox": self.sandbox,
            "python": platform.python_version(),
        }
        payload["signature"] = _sign(payload)
        return payload

    @property
    def outcome(self) -> str:
        if self.unsupported:
            return "unsupported"
        if self.timed_out:
            return "timeout"
        if self.result:
            return str(self.result.get("outcome") or "error")
        return "error"

    @property
    def detail(self) -> str:
        if self.unsupported:
            return self.unsupported
        if self.error:
            return self.error
        if self.result:
            return str(self.result.get("detail") or "")
        tail = self.stderr.strip().splitlines()
        return tail[-1] if tail else ""


SANDBOX = "bwrap"
_PROVENANCE_KEY = secrets.token_bytes(32)
_SANDBOX_AVAILABLE: bool | None = None


def _sign(payload: dict) -> str:
    stable = {key: value for key, value in payload.items() if key != "seconds"}
    body = json.dumps(stable, sort_keys=True, separators=(",", ":"))
    return hmac.new(_PROVENANCE_KEY, body.encode("utf-8"), hashlib.sha256).hexdigest()


def _is_sha256_hex(value: object) -> bool:
    if not isinstance(value, str) or not value or any(ch not in "0123456789abcdef" for ch in value):
        return False
    try:
        raw = bytes.fromhex(value)
    except ValueError:
        return False
    return len(raw) == hashlib.sha256().digest_size


def verify_provenance(provenance: object) -> str:
    """Return an empty string when ``provenance`` is a genuine harness record,
    otherwise the reason it is refused."""
    if not isinstance(provenance, dict):
        return "provenance is not a mapping"
    if provenance.get("engine") != "pqreadiness.harness":
        return "provenance did not come from the verification harness"
    if provenance.get("isolated") is not True:
        return "provenance does not record an isolated run"
    if provenance.get("sandbox") != SANDBOX:
        return "provenance does not record an OS-level sandbox"
    if not _is_sha256_hex(provenance.get("probe_sha256")):
        return "provenance probe hash is not a SHA-256 hex digest"
    if provenance.get("timed_out") is not False:
        return "provenance records a timed-out probe"
    limits = provenance.get("limits")
    if not isinstance(limits, dict):
        return "provenance has no limits"
    signature = provenance.get("signature")
    if not isinstance(signature, str):
        return "provenance has no harness signature"
    payload = {key: value for key, value in provenance.items() if key != "signature"}
    if not hmac.compare_digest(signature, _sign(payload)):
        return "provenance signature is not from this harness process"
    return ""


def _runtime_binds() -> list[Path]:
    """Host paths the probe runtime needs read-only inside the sandbox."""
    paths: dict[str, Path] = {}
    executable = Path(sys.executable).resolve()
    paths[str(executable)] = executable
    interpreter = executable.parent / ("python%d.%d" % sys.version_info[:2])
    if interpreter.exists():
        paths[str(interpreter)] = interpreter
    stdlib = Path(sysconfig.get_path("stdlib")).resolve()
    paths[str(stdlib)] = stdlib
    platstdlib = Path(sysconfig.get_path("platstdlib") or stdlib).resolve()
    paths[str(platstdlib)] = platstdlib
    purelib = Path(sysconfig.get_path("purelib")).resolve()
    paths[str(purelib)] = purelib
    for entry in site.getsitepackages():
        paths[str(Path(entry).resolve())] = Path(entry).resolve()
    for parent in (stdlib, purelib):
        candidate = parent.parent / "lib-dynload"
        if candidate.exists():
            paths[str(candidate.resolve())] = candidate.resolve()
    for name in ("lib", "lib64", "bin", "usr/lib", "usr/lib64", "usr/bin"):
        candidate = Path("/" + name)
        if candidate.is_dir() and not candidate.is_symlink():
            paths[str(candidate)] = candidate
    # Debian/Ubuntu keep the dynamic loader reachable through /lib and /lib64
    # symlinks into /usr; bwrap resolves the symlink on the host, but execvp of
    # a binary under /usr fails unless both the merged-/usr tree and the loader
    # symlink path exist inside the sandbox.
    symlink_paths: set[str] = set()
    for name in ("lib", "lib64", "bin"):
        candidate = Path("/" + name)
        if candidate.is_symlink() and candidate.exists():
            target = candidate.resolve()
            # Keep the symlink path itself as well as its target: the dynamic
            # loader is reached through /lib64/ld-linux-x86-64.so.2, and bwrap
            # resolves the symlink on the host, so the path must be bound under
            # its own name for execvp inside the sandbox to find it.
            symlink_paths.add(str(candidate))
            paths[str(target)] = target
    for name in ("etc/ld.so.cache", "etc/ld.so.conf", "etc/ld.so.conf.d",
                 "etc/localtime", "etc/nsswitch.conf", "etc/hosts",
                 "etc/passwd", "etc/group", "etc/resolv.conf",
                 "etc/ssl", "etc/pki", "etc/ca-certificates"):
        candidate = Path("/" + name)
        if candidate.exists():
            paths[str(candidate)] = candidate
    ordered: list[Path] = []
    for path in sorted(paths.values(), key=lambda p: (len(p.parts), str(p))):
        if any(path == kept or path.is_relative_to(kept) for kept in ordered):
            continue
        ordered.append(path)
    for name in symlink_paths:
        if Path(name) not in ordered:
            ordered.append(Path(name))
    return ordered


def _runtime_python() -> str:
    """Interpreter path that stays readable inside the minimal sandbox."""
    executable = Path(sys.executable).resolve()
    if executable.parts[:2] == ("/", "usr") and executable.exists():
        return str(executable)
    host_python = Path("/usr/bin/python3")
    if host_python.exists():
        return str(host_python)
    return str(executable)


_RUNTIME_BINDS: list[Path] | None = None


def _runspace_binds() -> list[Path]:
    global _RUNTIME_BINDS
    if _RUNTIME_BINDS is None:
        _RUNTIME_BINDS = _runtime_binds()
    return _RUNTIME_BINDS


def _probe_sandbox() -> bool:
    global _SANDBOX_AVAILABLE
    if _SANDBOX_AVAILABLE is not None:
        return _SANDBOX_AVAILABLE
    if os.name != "posix" or not hasattr(resource, "RLIMIT_AS"):
        _SANDBOX_AVAILABLE = False
        return False
    binary = shutil.which(SANDBOX)
    if not binary:
        _SANDBOX_AVAILABLE = False
        return False
    try:
        command = [
            binary, "--die-with-parent", "--new-session", "--clearenv",
            "--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp",
        ]
        for src in _runspace_binds():
            command.extend(["--ro-bind", str(src), str(src)])
        command.extend(["--unshare-net", "--unshare-pid",
                        "--unshare-ipc", "--unshare-uts",
                        "--setenv", "PATH", "/usr/local/bin:/usr/bin:/bin",
                        "--", _runtime_python(), "-c",
                        "import sys, tempfile, json, hashlib, subprocess;"
                        " assert not subprocess.run(['true']).returncode"])
        done = subprocess.run(
            command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, timeout=5,
        )
        _SANDBOX_AVAILABLE = done.returncode == 0
    except (OSError, subprocess.SubprocessError):
        _SANDBOX_AVAILABLE = False
    return _SANDBOX_AVAILABLE


def available() -> bool:
    """True only when ``bwrap`` is installed and its OS-sandbox probe works."""
    return _probe_sandbox()


_UNAVAILABLE = ("изолированный harness недоступен: bubblewrap (bwrap) не найден "
                "или проверка OS-песочницы не пройдена; проба не запускалась")


def run(script: str, *, root: str | Path, limits: Limits | None = None) -> Run:
    """Run one probe against ``root`` and return its result.

    The probe is ``PREAMBLE`` followed by ``script``; it must report through
    ``finish()``.  A probe that prints instead, crashes or overruns the limits
    yields ``ok=False`` with the reason, never a silent pass.
    """
    limits = limits or Limits()
    root = Path(root).resolve()
    probe_hash = hashlib.sha256(script.encode("utf-8")).hexdigest()
    binary = shutil.which(SANDBOX)
    if not binary or not available():
        return Run(limits=limits, probe_sha256=probe_hash,
                   isolated=False, sandbox="", unsupported=_UNAVAILABLE)
    workdir = Path(tempfile.mkdtemp(prefix="pqreadiness-test-"))
    result_path = workdir / "result.json"
    probe_path = workdir / "probe.py"
    started = time.monotonic()
    try:
        probe_path.write_text(PREAMBLE + "\n" + script, encoding="utf-8")
        python = _runtime_python()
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
            "PQR_TEST_LIMITS": json.dumps(limits.to_dict()),
        }
        command = [
            binary, "--die-with-parent", "--new-session", "--clearenv",
            "--dev", "/dev", "--proc", "/proc",
            "--tmpfs", "/tmp",
        ]
        for src in _RUNTIME_BINDS:
            if src.exists():
                command.extend(["--ro-bind", str(src), str(src)])
        if root != Path("/") and workdir not in root.parents and root != workdir:
            command.extend(["--ro-bind", str(root), str(root)])
        command.extend([
            "--bind", str(workdir), str(workdir),
            "--chdir", str(workdir),
            "--unshare-net", "--unshare-pid", "--unshare-ipc", "--unshare-uts",
        ])
        for key, value in env.items():
            command.extend(["--setenv", key, value])
        command.extend(["--", python, "-s", "-B", str(probe_path)])
        process = subprocess.Popen(
            command, cwd=str(workdir), stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            start_new_session=True,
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
            sandbox=SANDBOX,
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
