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
import importlib.metadata
import json
import os
import platform
import resource
import secrets
import selectors
import shutil
import signal
import site
import subprocess
import sysconfig
import sys
import tempfile
import time
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

PROVENANCE_PROTOCOL = "pqreadiness-provenance/3"
HARNESS_ID = "pqreadiness.harness"
try:
    HARNESS_VERSION = importlib.metadata.version("pqreadiness")
except importlib.metadata.PackageNotFoundError:  # pragma: no cover
    HARNESS_VERSION = "0.0.0"

DEFAULT_TIMEOUT = 10.0
DEFAULT_CPU_SECONDS = 5
DEFAULT_MEMORY_MB = 512
DEFAULT_FILE_MB = 8
PAYLOAD_PREFIX = "PQR_PROBE_PAYLOAD_V1:"
MAX_PAYLOAD_BYTES = 1024 * 1024
MAX_STDOUT_BYTES = 1024 * 1024
MAX_BUILD_OUTPUT_BYTES = 256 * 1024
MAX_STDERR_BYTES = 64 * 1024
OBSERVATIONS_INTEGRITY = "untrusted-worker"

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
PROJECT_ROOT = os.environ["PQR_TEST_ROOT"]
sys.path.insert(0, PROJECT_ROOT)
PAYLOAD_PREFIX = "PQR_PROBE_PAYLOAD_V1:"

def _emit_payload(payload):
    sys.stdout.write(PAYLOAD_PREFIX + json.dumps(payload, ensure_ascii=True,
                                                 allow_nan=False) + "\\n")
    sys.stdout.flush()

def finish(outcome, detail="", extra=None):
    payload = {"outcome": outcome, "detail": detail}
    if extra:
        payload.update(extra)
    _emit_payload(payload)

def finish_evidence(property_id, calls, variable="", target="", detail=""):
    """Report raw probe observations on stdout as untrusted worker testimony."""
    prop = {"id": property_id}
    if variable:
        prop["variable"] = variable
    payload = {"outcome": "evidence", "detail": detail,
               "protocol": "pqreadiness-probe/2", "test_version": "1",
               "property": prop, "target": {"function": target},
               "calls": calls}
    _emit_payload(payload)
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
    generated: bool = False
    generated_origin: str = ""
    isolated: bool = False
    sandbox: str = ""
    unsupported: str = ""
    run_id: str = ""
    started_at: str = ""
    finished_at: str = ""
    result_sha256: str = ""
    observations_integrity: str = OBSERVATIONS_INTEGRITY
    _attestation: str = field(default="", repr=False, compare=False)

    def provenance(self) -> dict:
        """The signed execution record attached to a verification result (§6.4).

        Only a ``Run`` produced by :func:`run` carries an attestation issued
        after a real execution; a hand-constructed ``Run(isolated=True, ...)``
        gets an unsigned record that every verifier refuses.  The signed
        payload covers the outcome, detail, probe hash, run id, exit code,
        limits, sandbox, timestamps and the result digest, so changing any of
        them invalidates the signature.
        """
        return _provenance_for_run(self)

    @property
    def outcome(self) -> str:
        if self.unsupported:
            return "unsupported"
        if self.timed_out:
            return "timeout"
        if self.error or self.exit_code not in (None, 0):
            return "error"
        if self.result:
            declared = str(self.result.get("outcome") or "error")
            return "ok" if declared == "evidence" else declared
        return "error"

    @property
    def detail(self) -> str:
        if self.unsupported:
            return self.unsupported
        if self.error:
            return self.error
        if self.exit_code not in (None, 0):
            tail = self.stderr.strip().splitlines()
            return tail[-1] if tail else f"процесс завершился с кодом {self.exit_code}"
        if self.result:
            return str(self.result.get("detail") or "")
        tail = self.stderr.strip().splitlines()
        return tail[-1] if tail else ""


SANDBOX = "bwrap"
_SANDBOX_AVAILABLE: bool | None = None


def _now_utc() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _canonical(payload: dict) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, allow_nan=False)


def _result_digest(result: dict | None) -> str:
    if result is None:
        return ""
    return hashlib.sha256(_canonical(result).encode("utf-8")).hexdigest()


def _generated_probe_source(script: object) -> str:
    from .verification import evidence as probe_evidence
    return probe_evidence.origin_of(script)


def _generated_probe_program(files: object, commands: object,
                             env: object) -> str:
    from .verification import evidence as probe_evidence
    return probe_evidence.origin_of_program_files(files, commands, env)


def _provenance_payload(run: "Run") -> dict:
    return {
        "engine": HARNESS_ID,
        "protocol": PROVENANCE_PROTOCOL,
        "harness_id": HARNESS_ID,
        "harness_version": HARNESS_VERSION,
        "isolated": run.isolated,
        "generated": bool(run.generated),
        "generated_origin": str(run.generated_origin),
        "probe_sha256": run.probe_sha256,
        "limits": run.limits.to_dict(),
        "seconds": run.seconds,
        "exit_code": run.exit_code,
        "timed_out": run.timed_out,
        "network": "blocked" if run.isolated else "none",
        "sandbox": run.sandbox,
        "python": platform.python_version(),
        "outcome": run.outcome,
        "detail": run.detail,
        "run_id": run.run_id,
        "started_at": run.started_at,
        "finished_at": run.finished_at,
        "result_sha256": run.result_sha256,
        "observations_integrity": run.observations_integrity,
    }


def _is_sha256_hex(value: object) -> bool:
    if not isinstance(value, str) or not value or any(ch not in "0123456789abcdef" for ch in value):
        return False
    try:
        raw = bytes.fromhex(value)
    except ValueError:
        return False
    return len(raw) == hashlib.sha256().digest_size


def _verify_provenance_impl(provenance: object, *, signing_key: bytes,
                            issued: Mapping[str, str],
                            expected_outcome: str | None = None,
                            expected_probe_sha256: str | None = None,
                            expected_exit_code: int | None = None,
                            expected_run_id: str | None = None,
                            expected_limits: dict | None = None,
                            expected_detail: str | None = None) -> str:
    """Return an empty string when ``provenance`` is a genuine harness record,
    otherwise the reason it is refused.

    A record is admitted only when its signature covers the whole payload,
    the run id was sealed by a real sandbox execution in this process, the
    payload equals the sealed snapshot of that run, and every expectation
    passed by the caller (outcome, probe hash, exit code, run id, limits,
    detail) matches.
    """
    if not isinstance(provenance, dict):
        return "provenance is not a mapping"
    if provenance.get("engine") != HARNESS_ID:
        return "provenance did not come from the verification harness"
    if provenance.get("protocol") != PROVENANCE_PROTOCOL:
        return "provenance protocol version is not supported"
    if provenance.get("harness_id") != HARNESS_ID:
        return "provenance harness id is not recognised"
    if provenance.get("harness_version") != HARNESS_VERSION:
        return "provenance harness version is not this harness"
    if provenance.get("attested") is not True:
        return "provenance has no harness attestation (Run was not produced by harness.run)"
    if provenance.get("isolated") is not True:
        return "provenance does not record an isolated run"
    if not isinstance(provenance.get("generated"), bool):
        return "provenance has no signed generated flag"
    generated_origin = provenance.get("generated_origin")
    if not isinstance(generated_origin, str):
        return "provenance has no signed generated origin"
    from .verification import evidence as probe_evidence
    if provenance.get("generated") is True:
        if not probe_evidence._known_origin(generated_origin):
            return "provenance generated flag has no trusted engine origin"
    elif generated_origin:
        return "provenance has a generated origin without the generated flag"
    if provenance.get("sandbox") != SANDBOX:
        return "provenance does not record an OS-level sandbox"
    if not _is_sha256_hex(provenance.get("probe_sha256")):
        return "provenance probe hash is not a SHA-256 hex digest"
    if provenance.get("timed_out") is not False:
        return "provenance records a timed-out probe"
    limits = provenance.get("limits")
    if not isinstance(limits, dict):
        return "provenance has no limits"
    run_id = provenance.get("run_id")
    if not isinstance(run_id, str) or not run_id:
        return "provenance has no run id"
    for field_name in ("outcome", "detail", "started_at", "finished_at",
                       "result_sha256", "probe_sha256"):
        if not isinstance(provenance.get(field_name), str):
            return f"provenance has no signed {field_name}"
    signature = provenance.get("signature")
    if not isinstance(signature, str) or not signature:
        return "provenance has no harness signature"
    payload = {key: value for key, value in provenance.items() if key != "signature"}
    try:
        body = _canonical(payload)
    except (TypeError, ValueError):
        return "provenance payload is not canonical JSON"
    expected_signature = hmac.new(signing_key, body.encode("utf-8"),
                                  hashlib.sha256).hexdigest()
    if not hmac.compare_digest(signature, expected_signature):
        return "provenance signature is not from this harness process"
    sealed_snapshot = issued.get(run_id)
    if sealed_snapshot is None:
        return "provenance run id was not issued by harness.run in this process"
    sealed = {key: value for key, value in payload.items() if key != "attested"}
    if _canonical(sealed) != sealed_snapshot:
        return "provenance payload does not match the attested run (tampered or replayed)"
    if expected_outcome is not None and provenance.get("outcome") != expected_outcome:
        return "provenance outcome does not match the recorded outcome"
    if expected_probe_sha256 is not None and \
            provenance.get("probe_sha256") != expected_probe_sha256:
        return "provenance probe hash does not match the record probe hash"
    if expected_exit_code is not None and \
            provenance.get("exit_code") != expected_exit_code:
        return "provenance exit code does not match the record exit code"
    if expected_run_id is not None and provenance.get("run_id") != expected_run_id:
        return "provenance run id does not match the record run id"
    if expected_limits is not None and provenance.get("limits") != expected_limits:
        return "provenance limits do not match the record limits"
    if expected_detail is not None and provenance.get("detail") != expected_detail:
        return "provenance detail does not match the record detail"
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
    for name in ("lib", "lib64", "bin", "usr/lib", "usr/lib64", "usr/bin",
                 "usr/libexec", "usr/share"):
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
                 "etc/ssl", "etc/pki", "etc/ca-certificates",
                 "etc/alternatives", "etc/mono", "usr/share/mono"):
        candidate = Path("/" + name)
        if candidate.exists():
            paths[str(candidate)] = candidate
    # Debian/Ubuntu JDK packages keep java.security under /etc/java-<release>;
    # the JVM refuses to start when that file is outside the sandbox.
    for candidate in sorted(Path("/etc").glob("java-*")):
        if candidate.is_dir():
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


def _collect_process(command: list[str], *, cwd: str, timeout: float,
                     max_stdout: int, max_stderr: int = MAX_STDERR_BYTES):
    """Run a worker with bounded streaming capture; kill on timeout/overflow."""
    process = subprocess.Popen(
        command, cwd=cwd, stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        start_new_session=True,
    )
    selector = selectors.DefaultSelector()
    for stream in (process.stdout, process.stderr):
        os.set_blocking(stream.fileno(), False)
        selector.register(stream, selectors.EVENT_READ)
    out = bytearray()
    err = bytearray()
    timed_out = False
    oversized = False
    killed = False
    deadline = time.monotonic() + max(0.0, timeout)
    try:
        while selector.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                if not killed:
                    if not timed_out:
                        timed_out = True
                    _kill(process)
                    killed = True
                    deadline = time.monotonic() + 2.0
                    continue
                break
            for key, _ in selector.select(timeout=min(remaining, 0.1)):
                stream = key.fileobj
                try:
                    chunk = stream.read(65536)
                except BlockingIOError:
                    continue
                except OSError:
                    selector.unregister(stream)
                    continue
                if not chunk:
                    selector.unregister(stream)
                    continue
                if stream is process.stdout:
                    if len(out) + len(chunk) > max_stdout:
                        oversized = True
                        if not killed:
                            _kill(process)
                            killed = True
                            deadline = time.monotonic() + 2.0
                        continue
                    out.extend(chunk)
                elif len(err) < max_stderr:
                    err.extend(chunk[:max_stderr - len(err)])
        try:
            process.wait(timeout=3.0)
        except subprocess.TimeoutExpired:
            timed_out = True
            _kill(process)
            process.wait()
    finally:
        selector.close()
        for stream in (process.stdout, process.stderr):
            try:
                stream.close()
            except OSError:
                pass
    return process.returncode, bytes(out), bytes(err), timed_out, oversized


def _parse_payload(raw: bytes) -> tuple[dict | None, str]:
    """Strict single-frame payload parser; worker output is untrusted data."""
    if len(raw) > MAX_PAYLOAD_BYTES:
        return None, f"probe payload exceeds {MAX_PAYLOAD_BYTES} bytes"
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None, "probe output is not valid UTF-8"
    if text.endswith("\n"):
        text = text[:-1]
    if "\n" in text or "\r" in text:
        return None, "probe output contains extra lines"
    if not text.startswith(PAYLOAD_PREFIX):
        return None, "no result: probe output has no payload frame"
    try:
        payload = json.loads(text[len(PAYLOAD_PREFIX):])
    except ValueError as exc:
        return None, f"invalid probe payload: {exc}"
    if not isinstance(payload, dict):
        return None, "probe payload must be a JSON object"
    return payload, ""


def _execute_probe(script: str, *, root: str | Path,
                   limits: Limits | None = None) -> Run:
    """Launch one worker in the OS sandbox; its stdout is untrusted testimony."""
    limits = limits or Limits()
    root = Path(root).resolve()
    probe_hash = hashlib.sha256(script.encode("utf-8")).hexdigest()
    started_at = _now_utc()
    binary = shutil.which(SANDBOX)
    if not binary or not available():
        return Run(
            limits=limits, probe_sha256=probe_hash, isolated=False, sandbox="",
            unsupported=_UNAVAILABLE, run_id=secrets.token_hex(16),
            started_at=started_at,
        )
    workdir = Path(tempfile.mkdtemp(prefix="pqreadiness-test-"))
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
        exit_code, stdout, stderr, timed_out, oversized = _collect_process(
            command, cwd=str(workdir), timeout=limits.timeout,
            max_stdout=MAX_STDOUT_BYTES)
        finished = Run(
            timed_out=timed_out,
            exit_code=exit_code,
            stdout=stdout.decode("utf-8", "replace")[-4000:],
            stderr=stderr.decode("utf-8", "replace")[-4000:],
            seconds=round(time.monotonic() - started, 3),
            limits=limits,
            probe_sha256=probe_hash,
            isolated=True,
            sandbox=SANDBOX,
            run_id=secrets.token_hex(16),
            started_at=started_at,
        )
        if oversized:
            finished.error = f"probe output exceeds {MAX_STDOUT_BYTES} bytes"
        elif not timed_out:
            payload, parse_error = _parse_payload(stdout)
            if exit_code == 0 and payload is not None:
                finished.result = payload
            elif parse_error:
                finished.error = parse_error
            elif exit_code != 0:
                finished.error = f"probe exited with code {exit_code}"
            else:
                finished.error = "the probe produced no result"
        finished.ok = (not timed_out and finished.error == ""
                       and finished.outcome in ("reproduced", "not-reproduced", "ok",
                                                "evidence", "reached", "not-reached",
                                                "inconclusive"))
        return finished
    except OSError as exc:
        return Run(
            seconds=round(time.monotonic() - started, 3), limits=limits,
            probe_sha256=probe_hash, error=f"cannot start the probe: {exc}",
            run_id=secrets.token_hex(16), started_at=started_at)
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


def _kill(process: subprocess.Popen) -> None:
    try:
        os.killpg(os.getpgid(process.pid), signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        process.kill()


_LAUNCHER = """\
import os, resource, sys
limits = {
    "cpu": int(os.environ.get("PQR_LIMIT_CPU", "5")),
    "mem": int(os.environ.get("PQR_LIMIT_MEM", "512")) * 1024 * 1024,
    "file": int(os.environ.get("PQR_LIMIT_FILE", "8")) * 1024 * 1024,
}
limits["nproc"] = int(os.environ.get("PQR_LIMIT_NPROC", "64"))
for name, value in (("RLIMIT_CPU", limits["cpu"]),
                    ("RLIMIT_AS", limits["mem"]),
                    ("RLIMIT_FSIZE", limits["file"]),
                    ("RLIMIT_NPROC", limits["nproc"]),
                    ("RLIMIT_CORE", 0)):
    if hasattr(resource, name):
        try:
            resource.setrlimit(getattr(resource, name), (value, value))
        except (ValueError, OSError):
            pass
os.execvp(sys.argv[1], sys.argv[1:])
"""

_PROGRAM_BINDS = ("/usr/local", "/opt", "/usr/include")


def _program_binds() -> list[Path]:
    return [Path(name) for name in _PROGRAM_BINDS
            if Path(name).exists() and Path(name) not in _RUNTIME_BINDS]


def _program_path() -> str:
    entries: list[str] = []
    for name in ("go", "javac", "java", "rustc", "cargo", "node",
                 "csc", "mcs", "mono-csc", "mono"):
        found = shutil.which(name)
        if not found:
            continue
        for directory in (Path(found).parent, Path(found).resolve().parent):
            text = str(directory)
            if text not in entries:
                entries.append(text)
    for fallback in ("/usr/local/bin", "/usr/bin", "/bin"):
        if fallback not in entries:
            entries.append(fallback)
    return ":".join(entries)


def _program_env(workdir: Path) -> dict[str, str]:
    env = {
        "PATH": _program_path(),
        "HOME": str(workdir),
        "TMPDIR": str(workdir),
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "GOPATH": str(workdir / ".gopath"),
        "GOCACHE": str(workdir / ".gocache"),
        "GO111MODULE": "off",
        "GOTOOLCHAIN": "local",
    }
    go = shutil.which("go")
    if go:
        root = Path(go).resolve().parent.parent
        if (root / "bin" / "go").exists():
            env["GOROOT"] = str(root)
    javac = shutil.which("javac")
    if javac:
        home = Path(javac).resolve().parent.parent
        if (home / "bin").is_dir():
            env["JAVA_HOME"] = str(home)
    for name, candidates in (("RUSTUP_HOME", ("/opt/rustup", "/usr/local/rustup")),
                             ("CARGO_HOME", ("/opt/cargo", "/usr/local/cargo"))):
        for candidate in candidates:
            if Path(candidate).is_dir():
                env[name] = candidate
                break
    return env


def _execute_program(files: Mapping[str, str], commands: list[Mapping[str, Any]],
                     *, root: str | Path, limits: Limits | None = None,
                     env: Mapping[str, str] | None = None) -> Run:
    """Run a generated program (build steps, then the probe) in the sandbox.

    Every command runs under the same bubblewrap sandbox with its own resource
    limits.  A command with ``"phase": "build"`` is a compiler invocation and
    gets a larger budget for the build itself (``BUILD_TIMEOUT``, more memory)
    because the caller's limits describe the probe run, not compilation; the
    final run step uses the given limits exactly.  ``probe_sha256`` covers the
    declared files and commands, so a provenance record names the exact
    generated source that ran.
    """
    limits = limits or Limits()
    root = Path(root).resolve()
    declared = {str(name): str(text) for name, text in files.items()}
    declared_env = {str(key): str(value) for key, value in (env or {}).items()}
    declared_commands = [dict(item) for item in commands]
    probe_hash = hashlib.sha256(_canonical(
        {"files": declared, "commands": declared_commands,
         "env": declared_env, "limits": limits.to_dict()}
    ).encode("utf-8")).hexdigest()
    started_at = _now_utc()
    if not declared_commands or any(not command.get("argv") for command in declared_commands):
        return Run(limits=limits, probe_sha256=probe_hash, isolated=False, sandbox="",
                   error="program has no executable command",
                   run_id=secrets.token_hex(16), started_at=started_at)
    binary = shutil.which(SANDBOX)
    if not binary or not available():
        return Run(
            limits=limits, probe_sha256=probe_hash, isolated=False, sandbox="",
            unsupported=_UNAVAILABLE, run_id=secrets.token_hex(16),
            started_at=started_at,
        )
    workdir = Path(tempfile.mkdtemp(prefix="pqreadiness-prog-")).resolve()
    started = time.monotonic()
    stdout = b""
    stderr = b""
    run_output = bytearray()
    oversized = False
    timed_out = False
    exit_code: int | None = None
    error = ""
    run_started: float | None = None
    try:
        for name, text in declared.items():
            if not name or "\x00" in name:
                return Run(limits=limits, probe_sha256=probe_hash, isolated=False,
                           sandbox="", error=f"file path escapes workdir: {name}",
                           run_id=secrets.token_hex(16), started_at=started_at)
            target = (workdir / name).resolve()
            if workdir not in target.parents:
                return Run(limits=limits, probe_sha256=probe_hash, isolated=False,
                           sandbox="", error=f"file path escapes workdir: {name}",
                           run_id=secrets.token_hex(16), started_at=started_at)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text, encoding="utf-8")
        (workdir / "_pqr_launch.py").write_text(_LAUNCHER, encoding="utf-8")
        base_env = _program_env(workdir)
        base_env.update({
            "PQR_TEST_ROOT": str(root),
            "PQR_TEST_LIMITS": json.dumps(limits.to_dict()),
        })
        base_env.update({str(key): str(value) for key, value in (env or {}).items()})
        binds = list(_runspace_binds()) + _program_binds()
        for command in commands:
            argv = [str(item) for item in command.get("argv", ())]
            phase = command.get("phase", "run")
            if phase == "build":
                timeout = max(limits.timeout, 60.0)
                cpu = max(limits.cpu_seconds, 30)
                mem = max(limits.memory_mb, 1024)
                nproc = 1024
            else:
                if run_started is None:
                    run_started = time.monotonic()
                timeout = limits.timeout
                cpu = limits.cpu_seconds
                mem = limits.memory_mb
                nproc = 128
            if command.get("memory_mb"):
                mem = max(mem, int(command["memory_mb"]))
            remaining = timeout - (time.monotonic() - run_started) if phase != "build" else timeout
            if remaining <= 0:
                timed_out = True
                break
            step_env = {**base_env,
                        **{str(k): str(v) for k, v in (command.get("env") or {}).items()},
                        "PQR_LIMIT_CPU": str(cpu),
                        "PQR_LIMIT_MEM": str(mem),
                        "PQR_LIMIT_NPROC": str(nproc),
                        "PQR_LIMIT_FILE": str(max(limits.file_mb, 64)
                                              if phase == "build" else limits.file_mb)}
            sandbox = [
                binary, "--die-with-parent", "--new-session", "--clearenv",
                "--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp",
            ]
            for src in binds:
                if src.exists():
                    sandbox.extend(["--ro-bind", str(src), str(src)])
            if root != Path("/") and workdir not in root.parents and root != workdir:
                sandbox.extend(["--ro-bind", str(root), str(root)])
            sandbox.extend([
                "--bind", str(workdir), str(workdir),
                "--chdir", str(workdir),
                "--unshare-net", "--unshare-pid", "--unshare-ipc", "--unshare-uts",
            ])
            for key, value in step_env.items():
                sandbox.extend(["--setenv", key, value])
            sandbox.extend(["--", _runtime_python(), "-s", "-B",
                            str(workdir / "_pqr_launch.py"), *argv])
            limit = MAX_BUILD_OUTPUT_BYTES if phase == "build" else MAX_STDOUT_BYTES
            exit_code, out, err, step_timed_out, step_oversized = _collect_process(
                sandbox, cwd=str(workdir), timeout=remaining, max_stdout=limit)
            timed_out = timed_out or step_timed_out
            stderr += err
            stdout = (stdout + out)[-(MAX_STDOUT_BYTES + 4000):]
            if phase != "build":
                run_output.extend(out)
            if step_oversized or len(run_output) > MAX_STDOUT_BYTES:
                oversized = True
                break
            if timed_out or exit_code != 0:
                break
        finished = Run(
            timed_out=timed_out,
            exit_code=exit_code,
            stdout=stdout.decode("utf-8", "replace")[-4000:],
            stderr=stderr.decode("utf-8", "replace")[-4000:],
            seconds=round(time.monotonic() - started, 3),
            limits=limits,
            probe_sha256=probe_hash,
            isolated=True,
            sandbox=SANDBOX,
            run_id=secrets.token_hex(16),
            started_at=started_at,
        )
        if oversized:
            finished.error = "program output exceeds output limit"
        elif not timed_out:
            tail = stderr.decode("utf-8", "replace").strip().splitlines()
            if exit_code != 0:
                finished.error = (tail[-1] if tail else
                                  f"program exited with code {exit_code}")[:300]
            else:
                payload, parse_error = _parse_payload(bytes(run_output))
                if payload is not None:
                    finished.result = payload
                else:
                    finished.error = parse_error or "the probe produced no result"
        finished.ok = (not timed_out and finished.error == "" and exit_code == 0
                       and finished.result is not None)
        return finished
    except OSError as exc:
        return Run(
            seconds=round(time.monotonic() - started, 3), limits=limits,
            probe_sha256=probe_hash, error=f"cannot start the probe: {exc}",
            run_id=secrets.token_hex(16), started_at=started_at)
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


def _make_authority(execute_probe, execute_program):
    """Build the per-process attestation authority as a closed capability.

    The two keys and the issued-run registry live only in this closure; no
    module-level function can seal an arbitrary ``Run``.  Sealing happens
    solely inside :func:`run`, after ``execute_probe`` launched ``bwrap``.
    """
    attestation_key = secrets.token_bytes(32)
    signing_key = secrets.token_bytes(32)
    issued: dict[str, str] = {}

    def seal(finished: Run) -> Run:
        if not finished.run_id:
            finished.run_id = secrets.token_hex(16)
        if not finished.started_at:
            finished.started_at = _now_utc()
        if not finished.finished_at:
            finished.finished_at = _now_utc()
        finished.result_sha256 = _result_digest(finished.result)
        body = _canonical(_provenance_payload(finished))
        finished._attestation = hmac.new(
            attestation_key, body.encode("utf-8"), hashlib.sha256).hexdigest()
        issued[finished.run_id] = body
        return finished

    def provenance(run: Run) -> dict:
        payload = _provenance_payload(run)
        body = _canonical(payload)
        expected = hmac.new(attestation_key, body.encode("utf-8"),
                            hashlib.sha256).hexdigest()
        if (not run._attestation
                or not hmac.compare_digest(run._attestation, expected)
                or issued.get(run.run_id) != body):
            payload["signature"] = ""
            payload["attested"] = False
            return payload
        payload["attested"] = True
        stable = {key: value for key, value in payload.items()
                  if key != "signature"}
        payload["signature"] = hmac.new(
            signing_key, _canonical(stable).encode("utf-8"),
            hashlib.sha256).hexdigest()
        return payload

    def verify_provenance(provenance: object, *,
                          expected_outcome: str | None = None,
                          expected_probe_sha256: str | None = None,
                          expected_exit_code: int | None = None,
                          expected_run_id: str | None = None,
                          expected_limits: dict | None = None,
                          expected_detail: str | None = None) -> str:
        """Return an empty string when ``provenance`` is a genuine harness
        record, otherwise the reason it is refused."""
        return _verify_provenance_impl(
            provenance, signing_key=signing_key, issued=issued,
            expected_outcome=expected_outcome,
            expected_probe_sha256=expected_probe_sha256,
            expected_exit_code=expected_exit_code,
            expected_run_id=expected_run_id,
            expected_limits=expected_limits,
            expected_detail=expected_detail,
        )

    def run(script: str, *, root: str | Path,
            limits: Limits | None = None) -> Run:
        """Run one probe against ``root`` and return its attributed result.

        The probe is ``PREAMBLE`` followed by ``script``; it must report
        through ``finish()``.  A probe that prints instead, crashes or
        overruns the limits yields ``ok=False`` with the reason, never a
        silent pass.  Only a record from a real sandbox run is sealed.
        """
        origin = _generated_probe_source(script)
        finished = execute_probe(script, root=root, limits=limits)
        finished.generated = bool(origin)
        finished.generated_origin = origin
        if finished.isolated:
            return seal(finished)
        return finished

    def run_program(files: Mapping[str, str],
                    commands: list[Mapping[str, Any]], *, root: str | Path,
                    limits: Limits | None = None,
                    env: Mapping[str, str] | None = None) -> Run:
        """Run a generated multi-step program (build, then probe) sealed the
        same way as :func:`run`; only a real sandbox run is attested."""
        origin = _generated_probe_program(files, commands, env)
        finished = execute_program(files, commands, root=root, limits=limits,
                                   env=env)
        finished.generated = bool(origin)
        finished.generated_origin = origin
        if finished.isolated:
            return seal(finished)
        return finished

    return run, run_program, provenance, verify_provenance


(run, run_program, _provenance_for_run,
 verify_provenance) = _make_authority(_execute_probe, _execute_program)
