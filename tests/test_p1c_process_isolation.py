"""P1-C adversarial contract: kernel process-creation boundary and fail-closed isolation."""
from __future__ import annotations

import ctypes
import functools
import json
import os
import platform
import subprocess
import sys
from pathlib import Path

import pytest

from pqreadiness import harness
from pqreadiness.verification import engine as verification_engine

_SUPERVISED_NPROC = "512"
_ALLOW = 0x7FFF0000
_DENY = 0x00050001
_ENOSYS_RET = 0x50026

_SYSCALLS = {
    "x86_64": {
        "arch": 0xC000003E, "seccomp": 317, "prlimit64": 302,
        "fork": 57, "vfork": 58, "clone": 56, "clone3": 435,
        "execve": 59, "execveat": 322,
    },
    "aarch64": {
        "arch": 0xC00000B7, "seccomp": 277, "prlimit64": 261,
        "fork": None, "vfork": None, "clone": 220, "clone3": 435,
        "execve": 221, "execveat": 281,
    },
}


_SUPPORTED_ARCHITECTURES = tuple(sorted(_SYSCALLS))
_SYSCALL_HEADERS = {
    "x86_64": (
        "/usr/include/x86_64-linux-gnu/asm/unistd_64.h",
        "/usr/include/asm/unistd_64.h",
    ),
    "aarch64": (
        "/usr/include/asm-generic/unistd.h",
        "/usr/include/aarch64-linux-gnu/asm/unistd.h",
        "/usr/include/asm/unistd.h",
    ),
}


class UnsupportedArchitecture(AssertionError):
    """The host architecture has no pinned P1-C syscall table."""


def _unsupported(machine: str, prefix: str) -> UnsupportedArchitecture:
    return UnsupportedArchitecture(
        f"{prefix} {machine}; supported architectures: "
        f"{', '.join(_SUPPORTED_ARCHITECTURES)}")


def _numbers():
    machine = platform.machine()
    if machine not in _SYSCALLS:
        raise _unsupported(machine, "raw syscall numbers are not pinned for")
    return _SYSCALLS[machine]


def _syscall_header_path(machine: str) -> Path:
    if machine not in _SYSCALL_HEADERS:
        raise _unsupported(machine, "syscall numbers are not pinned for")
    candidates = _SYSCALL_HEADERS[machine]
    for candidate in candidates:
        path = Path(candidate)
        if path.exists():
            return path
    raise AssertionError(
        f"Linux {machine} syscall header is not installed "
        f"(looked in: {', '.join(candidates)})")


def _nr_name(token: str) -> str | None:
    if not token.startswith("__NR"):
        return None
    rest = token[len("__NR"):]
    if rest.startswith("_"):
        rest = rest[1:]
    elif not rest[:1].isdigit():
        return None
    return rest or None


def _parse_syscall_header(path: Path) -> dict[str, int]:
    raw: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        parts = line.split()
        if len(parts) < 3 or parts[0] != "#define":
            continue
        name = _nr_name(parts[1])
        if name is None:
            continue
        raw[name] = parts[2]
    seen: dict[str, int] = {}
    for name, value in raw.items():
        for _ in range(4):
            if value.isdigit():
                seen[name] = int(value)
                break
            alias = _nr_name(value)
            if alias is None:
                break
            value = raw.get(alias, "")
    return seen


def _run_supervised(tmp_path: Path, body: str, *, preamble: bool = True,
                    env: dict[str, str] | None = None):
    worker = tmp_path / "probe.py"
    worker.write_text((harness.PREAMBLE + "\n" if preamble else "") + body,
                      encoding="utf-8")
    (tmp_path / "_pqr_supervisor.py").write_text(harness._SUPERVISOR,
                                                 encoding="utf-8")
    (tmp_path / "_pqr_launch.py").write_text(harness._LAUNCHER,
                                             encoding="utf-8")
    child_env = {"PQR_TEST_ROOT": str(tmp_path), "PATH": os.environ["PATH"],
                 "PQR_LIMIT_NPROC": _SUPERVISED_NPROC, **(env or {})}
    return subprocess.run(
        [sys.executable, "-s", "-B", str(tmp_path / "_pqr_launch.py"),
         harness.RELAY_FLAG, sys.executable, "-s", "-B",
         str(tmp_path / "_pqr_supervisor.py"),
         sys.executable, "-s", "-B", str(worker)],
        cwd=tmp_path, capture_output=True, text=True, env=child_env, timeout=30)


def _payload(proc):
    assert proc.returncode == 0, proc.stderr
    payload, error = harness._parse_payload(proc.stdout.encode("utf-8"))
    assert payload is not None, error
    return proc, payload


def _load_seccomp_scope():
    scope = {"ctypes": ctypes, "os": os, "platform": platform}
    exec(compile(harness._SECCOMP_SOURCE, "<seccomp>", "exec"), scope)
    return scope


@functools.lru_cache(maxsize=1)
def _kernel_notif_available() -> bool:
    """True when this kernel accepts seccomp USER_NOTIF in a disposable child.

    Installing the filter patches the calling process, so the probe always runs
    in a subprocess.  A kernel without USER_NOTIF (for example gVisor 4.19,
    where SECCOMP_GET_NOTIF_SIZES returns EINVAL) makes the launcher fail closed
    with ``seccomp-user-notif-unsupported`` before any target runs.
    """
    code = (
        "import ctypes, os, platform\n"
        "scope = {'ctypes': ctypes, 'os': os, 'platform': platform}\n"
        f"exec(compile({harness._SECCOMP_SOURCE!r}, '<seccomp>', 'exec'), scope)\n"
        "try:\n"
        "    fd = scope['install_process_filter_notif']()\n"
        "except Exception:\n"
        "    raise SystemExit(1)\n"
        "os.close(fd)\n"
    )
    proc = subprocess.run([sys.executable, "-s", "-B", "-c", code],
                          capture_output=True, text=True, timeout=30)
    return proc.returncode == 0


def _run_filter(program, arch, nr, args=()):
    words = {0: nr & 0xFFFFFFFF, 4: arch & 0xFFFFFFFF}
    for index, value in enumerate(args):
        words[16 + 8 * index] = value & 0xFFFFFFFF
        words[20 + 8 * index] = (value >> 32) & 0xFFFFFFFF
    acc = 0
    ip = 0
    while ip < len(program):
        code, jt, jf, k = program[ip]
        if code == 0x20:
            acc = words.get(k, 0)
        elif code == 0x15:
            ip += 1 + (jt if acc == k else jf)
            continue
        elif code == 0x35:
            ip += 1 + (jt if acc >= k else jf)
            continue
        elif code == 0x45:
            ip += 1 + (jt if (acc & k) != 0 else jf)
            continue
        elif code == 0x06:
            return k
        else:
            raise AssertionError(f"unexpected BPF opcode {code:#x}")
        ip += 1
    raise AssertionError("filter program fell off the end")


def _install_scope(*, machine: str = "x86_64", prctl_rc: int = 0,
                   prctl_errno: int = 0, syscall_rc: int = 0,
                   syscall_errno: int = 0):
    import ctypes as real_ctypes

    state = {"errno": 0}

    class FakeLib:
        def prctl(self, *args):
            if prctl_rc != 0:
                state["errno"] = prctl_errno
            return prctl_rc

        def syscall(self, *args):
            if syscall_rc != 0:
                state["errno"] = syscall_errno
            return syscall_rc

    class FakeCtypes:
        def __getattr__(self, name):
            if name == "CDLL":
                return lambda *a, **k: FakeLib()
            if name == "set_errno":
                return lambda value: state.__setitem__("errno", value)
            if name == "get_errno":
                return lambda: state["errno"]
            return getattr(real_ctypes, name)

    class FakePlatform:
        @staticmethod
        def machine():
            return machine

    scope = {"ctypes": FakeCtypes(), "os": os, "platform": FakePlatform()}
    exec(compile(harness._SECCOMP_SOURCE, "<seccomp>", "exec"), scope)
    return scope, state


def _write_script(tmp_path: Path, name: str, source: str) -> Path:
    path = tmp_path / name
    path.write_text(source, encoding="utf-8")
    return path


_STUB_BWRAP = r'''#!__PYTHON__
import os
import sys

args = sys.argv[1:]
env = dict(os.environ)
chdir = None
one = {"--dev", "--proc", "--tmpfs", "--chdir"}
two = {"--ro-bind", "--bind", "--setenv"}
i = 0
while i < len(args):
    arg = args[i]
    if arg == "--":
        i += 1
        break
    if arg in one:
        value = args[i + 1]
        if arg == "--chdir":
            chdir = value
        i += 2
        continue
    if arg in two:
        if arg == "--setenv":
            env[args[i + 1]] = args[i + 2]
        i += 3
        continue
    i += 1
if chdir:
    os.chdir(chdir)
# Unsandboxed stub shares the host uid, so RLIMIT_NPROC counts unrelated
# tasks; the host-wide limit would otherwise make the supervisor fork fail.
env["PQR_LIMIT_NPROC"] = "512"
os.execvpe(args[i], args[i:], env)
'''


def _stub_bwrap(tmp_path: Path, exit_code: int | None = None) -> Path:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    stub = bin_dir / "bwrap"
    if exit_code is None:
        source = _STUB_BWRAP.replace("__PYTHON__", sys.executable)
    else:
        source = f"#!{sys.executable}\nimport sys\nsys.exit({exit_code})\n"
    stub.write_text(source, encoding="utf-8")
    stub.chmod(0o755)
    return stub


# --- filter unit contract -------------------------------------------------


@pytest.mark.parametrize("machine", ["x86_64", "aarch64"])
def test_filter_unit_program_pins_numbers_and_rules(machine):
    numbers = _SYSCALLS[machine]
    scope = _load_seccomp_scope()
    arch = numbers["arch"]
    strict = scope["_build_process_filter"](machine, True)
    lax = scope["_build_process_filter"](machine, False)

    assert _run_filter(strict, arch, numbers["clone"], (0,)) == _DENY
    assert _run_filter(strict, arch, numbers["clone"], (17,)) == _DENY
    assert _run_filter(strict, arch, numbers["clone"],
                       (0x00010000 | 17,)) == _ALLOW
    assert _run_filter(strict, arch, numbers["clone"],
                       (0x00010000 << 32,)) == _DENY
    assert _run_filter(strict, arch, numbers["clone3"]) == _ENOSYS_RET
    assert _run_filter(strict, arch, numbers["execveat"]) == _DENY
    assert _run_filter(strict, arch, numbers["execve"]) == _DENY
    for name in ("fork", "vfork"):
        number = numbers[name]
        if number is not None:
            assert _run_filter(strict, arch, number) == _DENY
    assert _run_filter(strict, arch, numbers["clone"] | 0x40000000) == _DENY
    other_arch = 0xC00000B7 if machine == "x86_64" else 0xC000003E
    assert _run_filter(strict, other_arch, numbers["clone"]) == _DENY

    assert _run_filter(lax, arch, numbers["execve"]) == _ALLOW
    assert _run_filter(lax, arch, numbers["execveat"]) == _DENY
    assert _run_filter(lax, arch, numbers["clone"], (0,)) == _DENY
    assert _run_filter(lax, arch, numbers["clone"], (17,)) == _DENY
    assert _run_filter(lax, arch, numbers["clone3"]) == _ENOSYS_RET

    prlimit = numbers["prlimit64"]
    assert _run_filter(strict, arch, prlimit, (0, 6, 1)) == _DENY
    assert _run_filter(strict, arch, prlimit, (0, 0, 1)) == _ALLOW
    assert _run_filter(strict, arch, prlimit, (0, 7, 0)) == _ALLOW
    assert _run_filter(strict, arch, prlimit, (0, 7, 1)) == _DENY
    assert _run_filter(strict, arch, prlimit, (1, 6, 1)) == _DENY


def test_unsupported_architecture_is_rejected():
    scope = _load_seccomp_scope()
    for machine in ("mips", "i386", ""):
        with pytest.raises(scope["SeccompInstallError"],
                           match="unsupported architecture"):
            scope["_build_process_filter"](machine, True)


def test_syscall_numbers_match_kernel_headers():
    header = _syscall_header_path(platform.machine())
    seen = _parse_syscall_header(header)
    expected = _numbers()
    for name in ("fork", "vfork", "clone", "clone3", "execve", "execveat",
                 "seccomp", "prlimit64"):
        if expected[name] is None:
            assert name not in seen, (name, seen.get(name), header)
        else:
            assert seen.get(name) == expected[name], (
                name, seen.get(name), expected[name], header)


def test_supported_architectures_are_explicit():
    assert _SUPPORTED_ARCHITECTURES == ("aarch64", "x86_64")
    assert set(_SYSCALL_HEADERS) == set(_SYSCALLS)


def test_syscall_header_selection_is_architecture_specific(tmp_path, monkeypatch):
    x86 = tmp_path / "unistd_64.h"
    arm = tmp_path / "unistd.h"
    x86.write_text("#define __NR_clone 56\n", encoding="utf-8")
    arm.write_text("#define __NR_clone 220\n", encoding="utf-8")
    monkeypatch.setitem(_SYSCALL_HEADERS, "x86_64",
                        (str(tmp_path / "missing.h"), str(x86)))
    monkeypatch.setitem(_SYSCALL_HEADERS, "aarch64", (str(arm),))
    assert _syscall_header_path("x86_64") == x86
    assert _syscall_header_path("aarch64") == arm


def test_syscall_header_selection_rejects_unsupported_architectures():
    for machine in ("mips", "i386", "riscv64", ""):
        with pytest.raises(UnsupportedArchitecture) as excinfo:
            _syscall_header_path(machine)
        assert isinstance(excinfo.value, AssertionError)
        assert "syscall numbers are not pinned for" in str(excinfo.value)
        assert "supported architectures: aarch64, x86_64" in str(excinfo.value)


def test_syscall_numbers_reject_unsupported_architecture(monkeypatch):
    monkeypatch.setattr(platform, "machine", lambda: "riscv64")
    with pytest.raises(UnsupportedArchitecture,
                       match="raw syscall numbers are not pinned for riscv64"):
        _numbers()


def test_syscall_header_selection_fails_when_header_missing(tmp_path, monkeypatch):
    missing = tmp_path / "absent.h"
    monkeypatch.setitem(_SYSCALL_HEADERS, "x86_64", (str(missing),))
    with pytest.raises(AssertionError,
                       match="Linux x86_64 syscall header is not installed"):
        _syscall_header_path("x86_64")


def test_syscall_header_parser_resolves_numeric_aliases(tmp_path):
    header = tmp_path / "unistd.h"
    header.write_text(
        "#define __NR3264_fcntl 25\n"
        "#define __NR_fcntl __NR3264_fcntl\n"
        "#define __NR_clone 220\n"
        "#define __NR_not_a_number other\n"
        "#define NOT_A_SYSCALL 1\n",
        encoding="utf-8")
    assert _parse_syscall_header(header) == {
        "3264_fcntl": 25, "fcntl": 25, "clone": 220}


# --- scenarios 1-9: direct supervisor + preamble with raw libc ------------


def test_scenario_01_os_fork_blocked(tmp_path):
    proc = _run_supervised(tmp_path, (
        "import os, sys\n"
        "try:\n"
        "    os.fork()\n"
        "    print('OS_FORK_OK', file=sys.stderr)\n"
        "except ProcessBlocked as exc:\n"
        "    print('OS_FORK_BLOCKED', type(exc).__name__, file=sys.stderr)\n"
        "finish('not-reproduced', 'os-fork-blocked')\n"
    ))
    proc, payload = _payload(proc)
    assert payload == {"outcome": "not-reproduced", "detail": "os-fork-blocked"}
    assert "OS_FORK_BLOCKED ProcessBlocked" in proc.stderr
    assert "OS_FORK_OK" not in proc.stderr


def test_scenario_02_libc_fork_blocked(tmp_path):
    numbers = _numbers()
    raw = f"libc.syscall({numbers['fork']}, 0, 0, 0, 0, 0)" if numbers["fork"] else "libc.fork()"
    proc = _run_supervised(tmp_path, (
        "import ctypes, sys\n"
        "libc = ctypes.CDLL(None, use_errno=True)\n"
        "ctypes.set_errno(0)\n"
        "a = libc.fork()\n"
        "ae = ctypes.get_errno()\n"
        f"ctypes.set_errno(0)\n"
        f"b = {raw}\n"
        "be = ctypes.get_errno()\n"
        "print('LIBC_FORK', a, ae, b, be, file=sys.stderr)\n"
        "finish('not-reproduced', 'libc-fork-blocked' if (a, ae, b, be) == (-1, 1, -1, 1) else 'ESCAPED')\n"
    ))
    proc, payload = _payload(proc)
    assert payload["detail"] == "libc-fork-blocked", proc.stderr
    assert "LIBC_FORK -1 1 -1 1" in proc.stderr


def test_scenario_03_libc_vfork_blocked(tmp_path):
    numbers = _numbers()
    raw = []
    if numbers["vfork"] is not None:
        raw = [
            "ctypes.set_errno(0)",
            f"r = libc.syscall({numbers['vfork']}, 0, 0, 0, 0, 0)",
            "e = ctypes.get_errno()",
            "print('RAW_VFORK', r, e, file=sys.stderr)",
            "checks.append((r, e))",
        ]
    body = "\n".join([
        "import ctypes, sys",
        "libc = ctypes.CDLL(None, use_errno=True)",
        "checks = []",
        *raw,
        "if not hasattr(libc, 'vfork'):",
        "    print('VFORK_ABSENT', file=sys.stderr)",
        "else:",
        "    ctypes.set_errno(0)",
        "    r = libc.vfork()",
        "    e = ctypes.get_errno()",
        "    print('LIBC_VFORK', r, e, file=sys.stderr)",
        "    checks.append((r, e))",
        "ok = all(value == (-1, 1) for value in checks)",
        "detail = 'vfork-blocked' if ok and checks else ('vfork-absent' if not checks else 'ESCAPED')",
        "finish('not-reproduced', detail)",
    ]) + "\n"
    proc = _run_supervised(tmp_path, body)
    proc, payload = _payload(proc)
    if numbers["vfork"] is not None:
        assert payload["detail"] == "vfork-blocked", proc.stderr
        assert "RAW_VFORK -1 1" in proc.stderr
        assert "LIBC_VFORK -1 1" in proc.stderr
    else:
        assert "LIBC_VFORK -1 1" in proc.stderr or "VFORK_ABSENT" in proc.stderr
        assert payload["detail"] in ("vfork-blocked", "vfork-absent"), proc.stderr


def test_scenario_04_raw_clone_process_flags_blocked(tmp_path):
    numbers = _numbers()
    clone = numbers["clone"]
    proc = _run_supervised(tmp_path, (
        "import ctypes, sys\n"
        "libc = ctypes.CDLL(None, use_errno=True)\n"
        "results = []\n"
        "for flags in (0, 17):\n"
        "    ctypes.set_errno(0)\n"
        f"    r = libc.syscall({clone}, flags, 0, 0, 0, 0)\n"
        "    e = ctypes.get_errno()\n"
        "    results.append((r, e))\n"
        "print('CLONE_RESULTS', results, file=sys.stderr)\n"
        "finish('not-reproduced', 'clone-blocked' if results == [(-1, 1), (-1, 1)] else 'ESCAPED')\n"
    ))
    proc, payload = _payload(proc)
    assert payload["detail"] == "clone-blocked", proc.stderr
    assert "CLONE_RESULTS [(-1, 1), (-1, 1)]" in proc.stderr


def test_scenario_05_clone3_valid_and_invalid_arguments_return_enosys(tmp_path):
    numbers = _numbers()
    clone3 = numbers["clone3"]
    proc = _run_supervised(tmp_path, (
        "import ctypes, sys\n"
        "libc = ctypes.CDLL(None, use_errno=True)\n"
        "buf = ctypes.create_string_buffer(88)\n"
        "ctypes.set_errno(0)\n"
        f"valid = libc.syscall({clone3}, ctypes.byref(buf), ctypes.c_size_t(88), None, None, 0)\n"
        "valid_err = ctypes.get_errno()\n"
        "ctypes.set_errno(0)\n"
        f"invalid = libc.syscall({clone3}, None, ctypes.c_size_t(0), None, None, 0)\n"
        "invalid_err = ctypes.get_errno()\n"
        "print('CLONE3', valid, valid_err, invalid, invalid_err, file=sys.stderr)\n"
        "finish('not-reproduced', 'clone3-enosys' if (valid, valid_err, invalid, invalid_err) == (-1, 38, -1, 38) else 'ESCAPED')\n"
    ))
    proc, payload = _payload(proc)
    assert payload["detail"] == "clone3-enosys", proc.stderr
    assert "CLONE3 -1 38 -1 38" in proc.stderr


def test_scenario_06_execve_blocked(tmp_path):
    numbers = _numbers()
    proc = _run_supervised(tmp_path, (
        "import ctypes, sys\n"
        "libc = ctypes.CDLL(None, use_errno=True)\n"
        "path = b'/bin/true'\n"
        "argv = (ctypes.c_char_p * 2)()\n"
        "argv[0] = path\n"
        "envp = (ctypes.c_char_p * 1)()\n"
        "ctypes.set_errno(0)\n"
        f"r = libc.syscall({numbers['execve']}, ctypes.c_char_p(path), argv, envp)\n"
        "e = ctypes.get_errno()\n"
        "print('EXECVE', r, e, file=sys.stderr)\n"
        "finish('not-reproduced', 'execve-blocked' if (r, e) == (-1, 1) else 'ESCAPED')\n"
    ))
    proc, payload = _payload(proc)
    assert payload["detail"] == "execve-blocked", proc.stderr
    assert "EXECVE -1 1" in proc.stderr


def test_scenario_07_execveat_blocked(tmp_path):
    numbers = _numbers()
    proc = _run_supervised(tmp_path, (
        "import ctypes, sys\n"
        "libc = ctypes.CDLL(None, use_errno=True)\n"
        "path = b'/bin/true'\n"
        "argv = (ctypes.c_char_p * 2)()\n"
        "argv[0] = path\n"
        "envp = (ctypes.c_char_p * 1)()\n"
        "ctypes.set_errno(0)\n"
        f"r = libc.syscall({numbers['execveat']}, ctypes.c_long(-100), ctypes.c_char_p(path), argv, envp, 0)\n"
        "e = ctypes.get_errno()\n"
        "print('EXECVEAT', r, e, file=sys.stderr)\n"
        "finish('not-reproduced', 'execveat-blocked' if (r, e) == (-1, 1) else 'ESCAPED')\n"
    ))
    proc, payload = _payload(proc)
    assert payload["detail"] == "execveat-blocked", proc.stderr
    assert "EXECVEAT -1 1" in proc.stderr


def test_scenario_08_libc_system_cannot_create_marker(tmp_path):
    marker = tmp_path / "system-marker"
    proc = _run_supervised(tmp_path, (
        "import ctypes, os, sys\n"
        "libc = ctypes.CDLL(None, use_errno=True)\n"
        f"marker = {str(marker)!r}\n"
        "ctypes.set_errno(0)\n"
        "rc = libc.system(('touch %s' % marker).encode())\n"
        "err = ctypes.get_errno()\n"
        "print('SYSTEM', rc, err, os.path.exists(marker), file=sys.stderr)\n"
        "finish('not-reproduced', 'system-blocked' if rc != 0 and not os.path.exists(marker) else 'ESCAPED')\n"
    ))
    proc, payload = _payload(proc)
    assert payload["detail"] == "system-blocked", proc.stderr
    assert "SYSTEM" in proc.stderr
    assert "SYSTEM 0 " not in proc.stderr
    assert not marker.exists()


def test_scenario_09_thread_cannot_escape_or_weaken_filter(tmp_path):
    numbers = _numbers()
    marker = tmp_path / "thread-marker"
    body = f"""
import ctypes, json, os, sys, threading

clone_nr = {numbers['clone']}
seccomp_nr = {numbers['seccomp']}
marker = {str(marker)!r}
results = {{}}

def worker():
    c = ctypes.CDLL(None, use_errno=True)
    out = {{}}
    ctypes.set_errno(0)
    out["clone"] = [c.syscall(clone_nr, 0, 0, 0, 0, 0), ctypes.get_errno()]

    class F(ctypes.Structure):
        _fields_ = [("code", ctypes.c_ushort), ("jt", ctypes.c_ubyte),
                    ("jf", ctypes.c_ubyte), ("k", ctypes.c_uint)]

    class P(ctypes.Structure):
        _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.POINTER(F))]

    f = F(0x06, 0, 0, 0x7FFF0000)
    prog = P(1, ctypes.pointer(f))
    ctypes.set_errno(0)
    out["permissive_install"] = [c.syscall(seccomp_nr, 1, 0, ctypes.byref(prog)),
                                 ctypes.get_errno()]
    ctypes.set_errno(0)
    out["clone_after"] = [c.syscall(clone_nr, 0, 0, 0, 0, 0), ctypes.get_errno()]
    ctypes.set_errno(0)
    out["system"] = c.system(("touch '%s'" % marker).encode())
    out["marker"] = os.path.exists(marker)
    results["worker"] = out

t = threading.Thread(target=worker)
t.start()
t.join(10)
print("THREAD_RESULTS", json.dumps(results), file=sys.stderr)
ok = (not t.is_alive() and "worker" in results
      and results["worker"]["clone"] == [-1, 1]
      and results["worker"]["clone_after"] == [-1, 1]
      and results["worker"]["system"] != 0
      and results["worker"]["marker"] is False)
finish('not-reproduced', 'thread-contained' if ok else 'ESCAPED')
"""
    proc = _run_supervised(tmp_path, body)
    proc, payload = _payload(proc)
    assert payload["detail"] == "thread-contained", proc.stderr
    assert '"clone": [-1, 1]' in proc.stderr
    assert '"clone_after": [-1, 1]' in proc.stderr
    assert not marker.exists()


# --- scenarios 10-12: TSYNC and install failures ---------------------------


def test_scenario_10_tsync_covers_threads_existing_before_install(tmp_path):
    numbers = _numbers()
    script = _write_script(tmp_path, "tsync.py", (
        "import ctypes, json, os, platform, sys, threading\n"
        f"SOURCE = {harness._SECCOMP_SOURCE!r}\n"
        "scope = {'ctypes': ctypes, 'os': os, 'platform': platform}\n"
        "exec(compile(SOURCE, '<seccomp>', 'exec'), scope)\n"
        f"clone_nr = {numbers['clone']}\n"
        "started = threading.Barrier(3)\n"
        "release = threading.Event()\n"
        "results = {}\n"
        "def worker(name):\n"
        "    c = ctypes.CDLL(None, use_errno=True)\n"
        "    started.wait(10)\n"
        "    release.wait(10)\n"
        "    ctypes.set_errno(0)\n"
        "    rc = c.syscall(clone_nr, 0, 0, 0, 0, 0)\n"
        "    results[name] = [rc, ctypes.get_errno()]\n"
        "threads = [threading.Thread(target=worker, args=(n,)) for n in ('t1', 't2')]\n"
        "for t in threads:\n"
        "    t.start()\n"
        "started.wait(10)\n"
        "scope['install_process_filter'](True)\n"
        "release.set()\n"
        "for t in threads:\n"
        "    t.join(10)\n"
        "main_libc = ctypes.CDLL(None, use_errno=True)\n"
        "ctypes.set_errno(0)\n"
        "main_rc = main_libc.syscall(clone_nr, 0, 0, 0, 0, 0)\n"
        "print(json.dumps({'threads': results, 'main': [main_rc, ctypes.get_errno()]}))\n"
    ))
    proc = subprocess.run([sys.executable, "-s", "-B", str(script)],
                          capture_output=True, text=True, timeout=30,
                          env={"PATH": os.environ["PATH"]})
    assert proc.returncode == 0, proc.stderr
    observed = json.loads(proc.stdout)
    assert observed["threads"] == {"t1": [-1, 1], "t2": [-1, 1]}
    assert observed["main"] == [-1, 1]


def test_scenario_11_tsync_error_fails_closed(tmp_path):
    scope, _ = _install_scope(syscall_rc=-1, syscall_errno=22)
    with pytest.raises(scope["SeccompInstallError"],
                       match=r"seccomp\(TSYNC\) filter failed: Invalid argument"):
        scope["install_process_filter"](True)
    scope, _ = _install_scope(syscall_rc=-1, syscall_errno=3)
    with pytest.raises(scope["SeccompInstallError"],
                       match=r"seccomp\(TSYNC\) filter failed: No such process"):
        scope["install_process_filter"](False)
    scope, _ = _install_scope(syscall_rc=-4242, syscall_errno=0)
    with pytest.raises(scope["SeccompInstallError"],
                       match=r"seccomp\(TSYNC\) filter failed: kernel returned -4242"):
        scope["install_process_filter"](True)

    for mode, needle in (
        ("tsync_errno", "seccomp(TSYNC) filter failed: Invalid argument"),
        ("tsync_esrch", "seccomp(TSYNC) filter failed: No such process"),
        ("tsync_tid", "seccomp(TSYNC) filter failed: kernel returned -4242"),
    ):
        marker = tmp_path / f"marker-{mode}"
        proc = _run_preamble_failure(tmp_path, mode, marker)
        assert proc.returncode == 70, proc.stderr
        assert "preamble: cannot install process filter:" in proc.stderr
        assert needle in proc.stderr
        assert not marker.exists()
        assert "PQR_PROBE_PAYLOAD_V1" not in proc.stdout


def test_scenario_12_seccomp_install_error_fails_closed(tmp_path):
    scope, _ = _install_scope(prctl_rc=-1, prctl_errno=13)
    with pytest.raises(scope["SeccompInstallError"],
                       match="PR_SET_NO_NEW_PRIVS failed: Permission denied"):
        scope["install_process_filter"](True)
    scope, _ = _install_scope(machine="mips")
    with pytest.raises(scope["SeccompInstallError"],
                       match="unsupported architecture for process filter: mips"):
        scope["install_process_filter"](True)

    for mode, needle in (
        ("arch", "unsupported architecture for process filter: mips"),
        ("prctl", "PR_SET_NO_NEW_PRIVS failed: Permission denied"),
    ):
        marker = tmp_path / f"marker-{mode}"
        proc = _run_preamble_failure(tmp_path, mode, marker)
        assert proc.returncode == 70, proc.stderr
        assert "preamble: cannot install process filter:" in proc.stderr
        assert needle in proc.stderr
        assert not marker.exists()
        assert "PQR_PROBE_PAYLOAD_V1" not in proc.stdout


def test_supervisor_install_failure_never_starts_probe(tmp_path):
    fake = tmp_path / "fake"
    fake.mkdir()
    (fake / "platform.py").write_text(
        "def machine():\n    return 'mips'\n", encoding="utf-8")
    marker = tmp_path / "probe-ran"
    proc = _run_supervised(tmp_path, (
        "import os\n"
        f"open({str(marker)!r}, 'w').write('ran')\n"
        "finish('reproduced', 'MUST_NOT_RUN')\n"
    ), env={"PYTHONPATH": str(fake)})
    payload, error = harness._parse_payload(proc.stdout.encode("utf-8"))
    assert payload is not None, (error, proc.stderr)
    assert payload.get("outcome") == "error"
    assert payload.get("supervisor") is True
    assert harness._supervisor_failure(payload) is True
    assert not marker.exists()
    assert "MUST_NOT_RUN" not in proc.stdout


def _run_preamble_failure(tmp_path, mode, marker):
    driver = _write_script(tmp_path, f"driver-{mode}.py", (
        "import ctypes as _real_ctypes\n"
        "import os, platform as _real_platform, sys, types\n"
        "mode = os.environ['PQR_FAIL_MODE']\n"
        "state = {'errno': 0}\n"
        "class FakeLib:\n"
        "    def prctl(self, *args):\n"
        "        if mode == 'prctl':\n"
        "            state['errno'] = 13\n"
        "            return -1\n"
        "        return 0\n"
        "    def syscall(self, *args):\n"
        "        if mode == 'tsync_errno':\n"
        "            state['errno'] = 22\n"
        "            return -1\n"
        "        if mode == 'tsync_esrch':\n"
        "            state['errno'] = 3\n"
        "            return -1\n"
        "        if mode == 'tsync_tid':\n"
        "            state['errno'] = 0\n"
        "            return -4242\n"
        "        return 0\n"
        "fake_ctypes = types.ModuleType('ctypes')\n"
        "for name in ('Structure', 'POINTER', 'c_ushort', 'c_ubyte', 'c_uint', 'byref'):\n"
        "    setattr(fake_ctypes, name, getattr(_real_ctypes, name))\n"
        "fake_ctypes.CDLL = lambda *a, **k: FakeLib()\n"
        "fake_ctypes.set_errno = lambda value: state.__setitem__('errno', value)\n"
        "fake_ctypes.get_errno = lambda: state['errno']\n"
        "fake_platform = types.ModuleType('platform')\n"
        "fake_platform.machine = lambda: 'mips' if mode == 'arch' else _real_platform.machine()\n"
        "sys.modules['ctypes'] = fake_ctypes\n"
        "sys.modules['platform'] = fake_platform\n"
        f"source = {harness.PREAMBLE!r} + ("
        "\"\\nopen(os.environ['PQR_MARKER'], 'w').write('RAN')\\n\"\n"
        "\"finish('reproduced', 'MUST_NOT_APPEAR')\\n\")\n"
        "scope = {'__name__': '__main__'}\n"
        "exec(compile(source, 'probe.py', 'exec'), scope)\n"
    ))
    env = {"PQR_TEST_ROOT": str(tmp_path), "PQR_MARKER": str(marker),
           "PQR_FAIL_MODE": mode, "PATH": os.environ["PATH"]}
    return subprocess.run([sys.executable, "-s", "-B", str(driver)],
                          capture_output=True, text=True, timeout=30,
                          env=env, cwd=tmp_path)


# --- scenarios 13-14: bwrap missing or broken refuses before any probe -----


def _probe_payload_script(marker: Path) -> str:
    return (
        "import os\n"
        f"open({str(marker)!r}, 'w').write('ran')\n"
        "finish('reproduced', 'MUST_NOT_RUN')\n"
    )


def test_scenario_13_missing_bwrap_refuses_probe_and_program(tmp_path, monkeypatch):
    root = tmp_path / "root"
    root.mkdir()
    marker = tmp_path / "probe-ran"
    probe = _probe_payload_script(marker)
    created = []
    original = harness.tempfile.mkdtemp

    def recording_mkdtemp(*args, **kwargs):
        created.append(args)
        raise AssertionError("workdir must not be created without bwrap")

    monkeypatch.setattr(harness, "_SANDBOX_AVAILABLE", None)
    monkeypatch.setattr(harness.shutil, "which", lambda name: None)
    monkeypatch.setattr(harness.tempfile, "mkdtemp", recording_mkdtemp)
    assert harness.available() is False

    run = harness.run(probe, root=root, limits=harness.Limits(timeout=10))
    assert run.unsupported == harness._UNAVAILABLE
    assert run.isolated is False
    assert run.sandbox == ""
    assert run.result is None
    assert run.outcome == "unsupported"
    assert verification_engine.probe_assessment(run)[0] == "unsupported"

    program = harness.run_program(
        {"probe.py": probe},
        [{"phase": "run", "argv": [sys.executable, "-s", "-B", "probe.py"]}],
        root=root, limits=harness.Limits(timeout=10))
    assert program.unsupported == harness._UNAVAILABLE
    assert program.isolated is False
    assert program.sandbox == ""
    assert program.result is None
    assert program.outcome == "unsupported"
    assert created == []
    assert not marker.exists()


def test_scenario_14_broken_bwrap_refuses_probe_and_program(tmp_path, monkeypatch):
    root = tmp_path / "root"
    root.mkdir()
    marker = tmp_path / "probe-ran"
    probe = _probe_payload_script(marker)
    stub = _stub_bwrap(tmp_path, exit_code=1)
    monkeypatch.setenv("PATH", f"{stub.parent}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.setattr(harness, "_SANDBOX_AVAILABLE", None)
    created = []

    def recording_mkdtemp(*args, **kwargs):
        created.append(args)
        raise AssertionError("workdir must not be created with broken bwrap")

    monkeypatch.setattr(harness.tempfile, "mkdtemp", recording_mkdtemp)
    assert harness.available() is False

    run = harness.run(probe, root=root, limits=harness.Limits(timeout=10))
    assert run.unsupported == harness._UNAVAILABLE
    assert run.isolated is False
    assert run.result is None
    assert run.outcome == "unsupported"
    assert verification_engine.probe_assessment(run)[0] == "unsupported"

    program = harness.run_program(
        {"probe.py": probe},
        [{"phase": "run", "argv": [sys.executable, "-s", "-B", "probe.py"]}],
        root=root, limits=harness.Limits(timeout=10))
    assert program.unsupported == harness._UNAVAILABLE
    assert program.isolated is False
    assert program.result is None
    assert created == []
    assert not marker.exists()


# --- scenario 15 + launcher confine + real bwrap --------------------------


def test_launcher_confine_flag_installs_kernel_filter(tmp_path):
    numbers = _numbers()
    launcher = _write_script(tmp_path, "_pqr_launch.py", harness._LAUNCHER)
    body = (
        "import ctypes, json, os\n"
        "c = ctypes.CDLL(None, use_errno=True)\n"
        "ctypes.set_errno(0)\n"
        f"rc = c.syscall({numbers['clone']}, 0, 0, 0, 0, 0)\n"
        "err = ctypes.get_errno()\n"
        "os.write(3, ('PQR_PROBE_PAYLOAD_V1:' + json.dumps("
        "{'outcome': 'not-reproduced', 'detail': 'clone=%d errno=%d' % (rc, err)}) + '\\n').encode())\n"
    )
    script = _write_script(tmp_path, "confined.py", body)
    resolved_python = os.path.realpath(sys.executable)
    python_dir = os.path.dirname(resolved_python)
    manifest = {"v": 1, "workdir": os.path.realpath(tmp_path),
                "path": [python_dir], "ro_roots": [os.path.dirname(python_dir)]}
    env = {"PATH": os.environ["PATH"], "PQR_LIMIT_NPROC": _SUPERVISED_NPROC,
           "PQR_LIMIT_CPU": "10", "PQR_LIMIT_MEM": "512", "PQR_LIMIT_FILE": "8",
           "PQR_CONFINED_RESOLVE": json.dumps(manifest)}
    proc = subprocess.run(
        [sys.executable, "-s", "-B", str(launcher), harness.RELAY_FLAG,
         harness.CONFINE_FLAG, sys.executable, "-s", "-B", str(script)],
        capture_output=True, text=True, env=env, timeout=30, cwd=tmp_path)
    if not _kernel_notif_available():
        assert proc.returncode == 1, proc.stderr
        assert "cannot confine probe worker: seccomp-user-notif-unsupported:" in proc.stderr
        assert "confined exec: cannot establish seccomp listener: handshake EOF" in proc.stderr
        assert proc.stdout == ""
        return
    assert proc.returncode == 0, proc.stderr
    payload, error = harness._parse_payload(proc.stdout.encode("utf-8"))
    assert payload is not None, (error, proc.stderr)
    assert payload == {"outcome": "not-reproduced", "detail": "clone=-1 errno=1"}


def test_scenario_15_supervisor_reports_result_after_blocked_fork(tmp_path):
    marker = tmp_path / "probe-ran"
    proc = _run_supervised(tmp_path, (
        "import ctypes, os, sys\n"
        "libc = ctypes.CDLL(None, use_errno=True)\n"
        "try:\n"
        "    os.fork()\n"
        "except ProcessBlocked:\n"
        "    pass\n"
        "ctypes.set_errno(0)\n"
        "rc = libc.fork()\n"
        "err = ctypes.get_errno()\n"
        f"marker = {str(marker)!r}\n"
        "sys_rc = libc.system(('touch %s' % marker).encode())\n"
        "finish('not-reproduced', 'blocked fork=%d errno=%d system=%d marker=%s' "
        "% (rc, err, sys_rc, os.path.exists(marker)))\n"
    ))
    proc, payload = _payload(proc)
    assert harness._supervisor_failure(payload) is False
    assert payload["outcome"] == "not-reproduced"
    assert "fork=-1 errno=1" in payload["detail"]
    assert "marker=False" in payload["detail"]
    assert not marker.exists()

    crash = _run_supervised(tmp_path, "import os\nos.fork()\n")
    error_payload, error = harness._parse_payload(crash.stdout.encode("utf-8"))
    assert error_payload is not None, (error, crash.stderr)
    assert error_payload.get("outcome") == "error"
    assert error_payload.get("supervisor") is True
    assert harness._supervisor_failure(error_payload) is True


def test_stub_bwrap_production_path_reports_blocked_and_error(tmp_path, monkeypatch):
    root = tmp_path / "root"
    root.mkdir()
    stub = _stub_bwrap(tmp_path)
    monkeypatch.setenv("PATH", f"{stub.parent}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.setattr(harness, "_SANDBOX_AVAILABLE", None)
    assert harness.available() is True

    marker = root / "probe-ran"
    probe = (
        "import ctypes, os, sys\n"
        "libc = ctypes.CDLL(None, use_errno=True)\n"
        "try:\n"
        "    os.fork()\n"
        "except ProcessBlocked:\n"
        "    pass\n"
        "ctypes.set_errno(0)\n"
        "rc = libc.fork()\n"
        "err = ctypes.get_errno()\n"
        f"marker = {str(marker)!r}\n"
        "sys_rc = libc.system(('touch %s' % marker).encode())\n"
        "finish('not-reproduced', 'fork=%d errno=%d system=%d marker=%s' "
        "% (rc, err, sys_rc, os.path.exists(marker)))\n"
    )
    run = harness.run(probe, root=root, limits=harness.Limits(timeout=10))
    assert run.isolated is True, (run.error, run.stderr)
    assert run.sandbox == "bwrap"
    assert run.ok is True, (run.error, run.stderr)
    assert run.outcome == "not-reproduced"
    assert "fork=-1 errno=1" in run.detail
    assert "marker=False" in run.detail
    assert not marker.exists()

    crash = harness.run("import os\nos.fork()\n", root=root,
                        limits=harness.Limits(timeout=10))
    assert crash.isolated is True
    assert crash.outcome == "error"
    assert crash.ok is False
    assert verification_engine.probe_assessment(crash)[0] == "error"


def test_stub_bwrap_run_program_run_phase_is_confined(tmp_path, monkeypatch):
    root = tmp_path / "root"
    root.mkdir()
    stub = _stub_bwrap(tmp_path)
    monkeypatch.setenv("PATH", f"{stub.parent}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.setattr(harness, "_SANDBOX_AVAILABLE", None)
    assert harness.available() is True
    body = (
        "import ctypes, json, os\n"
        "libc = ctypes.CDLL(None, use_errno=True)\n"
        "ctypes.set_errno(0)\n"
        "rc = libc.fork()\n"
        "err = ctypes.get_errno()\n"
        "payload = {'outcome': 'not-reproduced', 'detail': 'fork=%d errno=%d' % (rc, err)}\n"
        "os.write(3, ('PQR_PROBE_PAYLOAD_V1:' + json.dumps(payload) + '\\n').encode())\n"
    )
    run = harness.run_program(
        {"probe.py": body},
        [{"phase": "run", "argv": [harness._runtime_python(), "-s", "-B", "probe.py"]}],
        root=root, limits=harness.Limits(timeout=10))
    assert run.isolated is True, (run.error, run.stderr)
    if not _kernel_notif_available():
        assert run.ok is False
        assert run.result is None
        assert run.stdout == ""
        assert "seccomp-user-notif-unsupported:" in run.stderr
        return
    assert run.ok is True, (run.error, run.stderr)
    assert run.result == {"outcome": "not-reproduced", "detail": "fork=-1 errno=1"}


@pytest.fixture
def bwrap_sandbox(tmp_path, monkeypatch):
    if harness.available():
        return "bwrap"
    if os.environ.get("PQR_REQUIRE_BWRAP") == "1":
        pytest.fail("bubblewrap OS sandbox is unavailable and PQR_REQUIRE_BWRAP=1")
    stub = _stub_bwrap(tmp_path)
    monkeypatch.setenv("PATH", f"{stub.parent}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.setattr(harness, "_SANDBOX_AVAILABLE", None)
    assert harness.available() is True
    return "stub"


def test_real_bwrap_probe_blocks_process_creation_and_reports_result(tmp_path, bwrap_sandbox):
    root = tmp_path / "root"
    root.mkdir()
    probe = (
        "import ctypes, os, sys\n"
        "libc = ctypes.CDLL(None, use_errno=True)\n"
        "try:\n"
        "    os.fork()\n"
        "except ProcessBlocked:\n"
        "    pass\n"
        "ctypes.set_errno(0)\n"
        "rc = libc.fork()\n"
        "err = ctypes.get_errno()\n"
        "marker = os.path.join(os.getcwd(), 'probe-ran')\n"
        "sys_rc = libc.system(('touch %s' % marker).encode())\n"
        "finish('not-reproduced', 'fork=%d errno=%d system=%d marker=%s' "
        "% (rc, err, sys_rc, os.path.exists(marker)))\n"
    )
    run = harness.run(probe, root=root, limits=harness.Limits(timeout=10))
    assert run.isolated is True, (run.error, run.stderr)
    assert run.ok is True, (run.error, run.stderr)
    assert "fork=-1 errno=1" in run.detail
    assert "marker=False" in run.detail


def test_real_bwrap_run_program_run_phase_is_confined(tmp_path, bwrap_sandbox):
    root = tmp_path / "root"
    root.mkdir()
    body = (
        "import ctypes, json, os\n"
        "libc = ctypes.CDLL(None, use_errno=True)\n"
        "ctypes.set_errno(0)\n"
        "rc = libc.fork()\n"
        "err = ctypes.get_errno()\n"
        "payload = {'outcome': 'not-reproduced', 'detail': 'fork=%d errno=%d' % (rc, err)}\n"
        "os.write(3, ('PQR_PROBE_PAYLOAD_V1:' + json.dumps(payload) + '\\n').encode())\n"
    )
    run = harness.run_program(
        {"probe.py": body},
        [{"phase": "run", "argv": [harness._runtime_python(), "-s", "-B", "probe.py"]}],
        root=root, limits=harness.Limits(timeout=10))
    assert run.isolated is True, (run.error, run.stderr)
    if not _kernel_notif_available():
        assert run.ok is False
        assert run.result is None
        assert run.stdout == ""
        assert "seccomp-user-notif-unsupported:" in run.stderr
        return
    assert run.ok is True, (run.error, run.stderr)
    assert run.result == {"outcome": "not-reproduced", "detail": "fork=-1 errno=1"}


# --- confined manifest program path: only ro-bound system directories ------


def _fake_toolchain(directory: Path, name: str) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    binary = directory / name
    binary.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    binary.chmod(0o755)
    return binary


def _inside_any(entry: str, roots) -> bool:
    return any(entry == str(root) or entry.startswith(str(root).rstrip("/") + "/")
               for root in roots)


def test_program_path_ignores_cargo_bin_outside_sandbox_roots(tmp_path, monkeypatch):
    home_bin = tmp_path / "home" / ".cargo" / "bin"
    _fake_toolchain(home_bin, "rustc")
    monkeypatch.setenv("PATH", f"{home_bin}:/usr/local/bin:/usr/bin:/bin")
    roots = harness._program_roots()
    path = harness._program_path().split(":")
    assert str(home_bin) not in path
    assert "/usr/bin" in path
    assert all(_inside_any(entry, roots) for entry in path)
    confined = harness._confined_path(tmp_path / "work")
    assert str(home_bin) not in confined
    assert confined and all(_inside_any(entry, roots) for entry in confined)


def test_sandbox_which_skips_disallowed_hit_and_finds_allowed_later(tmp_path, monkeypatch):
    home_bin = tmp_path / "home" / ".cargo" / "bin"
    _fake_toolchain(home_bin, "rustc")
    system_root = (tmp_path / "system").resolve()
    system_bin = system_root / "bin"
    _fake_toolchain(system_bin, "rustc")
    roots = harness._program_roots() + [system_root]
    monkeypatch.setattr(harness, "_program_roots", lambda: roots)
    monkeypatch.setattr(harness, "_PROGRAM_DENIED", ())
    monkeypatch.setenv("PATH", f"{home_bin}:{system_bin}:/usr/bin")
    assert harness.sandbox_which("rustc") == str(system_bin / "rustc")
    path = harness._program_path().split(":")
    assert str(home_bin) not in path
    assert str(system_bin.resolve()) in path


def test_sandbox_which_rejects_binary_only_in_unbound_dir(tmp_path, monkeypatch):
    home_bin = tmp_path / "home" / ".cargo" / "bin"
    _fake_toolchain(home_bin, "pqr-unbound-tool")
    monkeypatch.setenv("PATH", f"{home_bin}:/usr/bin")
    assert harness.sandbox_which("pqr-unbound-tool") is None
    assert str(home_bin) not in harness._program_path().split(":")


def test_program_env_does_not_take_goroot_or_java_home_from_unbound_dirs(tmp_path, monkeypatch):
    home = tmp_path / "home"
    go = _fake_toolchain(home / "go" / "bin", "go")
    javac = _fake_toolchain(home / "jdk" / "bin", "javac")
    table = {"go": str(go), "javac": str(javac)}
    monkeypatch.setattr(harness.shutil, "which", lambda name: table.get(name))
    monkeypatch.setenv("PATH", f"{home / 'go' / 'bin'}:{home / 'jdk' / 'bin'}:/usr/bin")
    env = harness._program_env(tmp_path / "work")
    assert env.get("GOROOT") != str(home / "go")
    assert env.get("JAVA_HOME") != str(home / "jdk")
    path = env["PATH"].split(":")
    assert str(home / "go" / "bin") not in path
    assert str(home / "jdk" / "bin") not in path
