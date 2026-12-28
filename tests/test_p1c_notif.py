"""P1-C USER_NOTIF unit and policy tests (no real kernel listener required)."""
from __future__ import annotations

import array
import ctypes
import errno
import json
import os
import socket
import struct
import sys

import pytest

from pqreadiness import harness


ARCH = {"x86_64": 0xC000003E, "aarch64": 0xC00000B7}
NUMBERS = {
    "x86_64": {"execve": 59, "seccomp": 317, "prlimit64": 302, "setrlimit": 160},
    "aarch64": {"execve": 221, "seccomp": 277, "prlimit64": 261, "setrlimit": 164},
}
CLONE = {"x86_64": 56, "aarch64": 220}
CLONE3 = 435
EXECVEAT = {"x86_64": 322, "aarch64": 281}
FORK = {"x86_64": 57, "aarch64": None}
VFORK = {"x86_64": 58, "aarch64": None}


def _platform(machine="x86_64"):
    class FakePlatform:
        @staticmethod
        def machine():
            return machine
    return FakePlatform()


def _load_scope(machine="x86_64", ctypes_module=None):
    scope = {"ctypes": ctypes_module or ctypes, "os": os,
             "platform": _platform(machine)}
    exec(compile(harness._SECCOMP_SOURCE, "<seccomp>", "exec"), scope)
    return scope


def _load_launcher():
    ns = {"__name__": "pqr_launcher_unit", "__file__": "/nonexistent/_pqr_launch.py"}
    exec(compile(harness._LAUNCHER, "<launcher>", "exec"), ns)
    return ns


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
            raise AssertionError("unexpected BPF opcode %#x" % code)
        ip += 1
    raise AssertionError("filter program fell off the end")


def _notif_bytes(scope, *, nr, arch, pid=4242, flags=0,
                 notif_id=0x1122334455667788):
    req = scope["_SeccompNotif"]()
    req.id = notif_id
    req.pid = pid
    req.flags = flags
    req.data.nr = nr
    req.data.arch = arch
    return bytes(req)


def _handler_scope(sends, id_valid=True):
    scope = _load_scope()
    scope["_notif_id_valid"] = (
        (lambda fd, req_id: id_valid) if not callable(id_valid)
        else (lambda fd, req_id: id_valid(req_id)))

    def fake_send(fd, notif_id, val=0, error=0, flags=0):
        if callable(sends):
            return sends(fd, notif_id, val, error, flags)
        sends.append({"fd": fd, "id": notif_id, "val": val,
                      "error": error, "flags": flags})
        return None

    scope["_notif_send"] = fake_send
    return scope


# --- constants and ABI ------------------------------------------------------


def test_notif_constants_and_struct_layout():
    scope = _load_scope()
    assert scope["PRLIMIT_WRITE_RESOURCES"] == (0,)
    assert scope["NOTIF_MACHINES"] == ("x86_64",)
    assert scope["SECCOMP_RET_USER_NOTIF"] == 0x7FC00000
    assert scope["SECCOMP_USER_NOTIF_FLAG_CONTINUE"] == 1
    assert scope["SECCOMP_FILTER_FLAG_NEW_LISTENER"] == 8
    assert scope["SECCOMP_GET_NOTIF_SIZES"] == 3
    assert scope["SECCOMP_IOCTL_NOTIF_RECV"] == 0xC0502100
    assert scope["SECCOMP_IOCTL_NOTIF_SEND"] == 0xC0182101
    assert scope["SECCOMP_IOCTL_NOTIF_ID_VALID"] == 0x40082102
    assert scope["_SECCOMP_NOTIF_SIZE"] == 80
    assert scope["_SECCOMP_NOTIF_RESP_SIZE"] == 24
    assert scope["_SECCOMP_DATA_SIZE"] == 64
    assert scope["STATE_INITIAL_EXEC_PENDING"] == "initial-exec-pending"
    assert scope["STATE_CONTINUE_IN_FLIGHT"] == "continue-in-flight"
    assert scope["STATE_DENY_ALL"] == "deny-all"
    assert scope["STATE_ABORTED"] == "aborted"
    assert scope["NOTIF_DETAIL_BLOCKED"] == "second-execve-blocked"
    assert ctypes.sizeof(scope["_SeccompNotif"]) == 80
    assert ctypes.sizeof(scope["_SeccompNotifResp"]) == 24
    assert ctypes.sizeof(scope["_SeccompData"]) == 64
    assert ctypes.sizeof(scope["_SeccompNotifSizes"]) == 6
    assert callable(scope["install_process_filter_notif"])
    assert callable(scope["_handle_notification"])


def test_assert_notif_abi_queries_kernel_and_rejects_mismatch():
    scope = _load_scope()
    calls = []

    def fake_sizes(machine):
        calls.append(machine)
        return (80, 24, 64)

    scope["_kernel_notif_sizes"] = fake_sizes
    assert scope["_assert_notif_abi"]("x86_64") is None
    assert calls == ["x86_64"]

    scope["_kernel_notif_sizes"] = lambda machine: (80, 24, 128)
    with pytest.raises(scope["SeccompInstallError"]) as excinfo:
        scope["_assert_notif_abi"]("x86_64")
    assert str(excinfo.value).startswith("seccomp-user-notif-unsupported: ")

    def broken(machine):
        raise scope["SeccompInstallError"](
            "seccomp-user-notif-unsupported: SECCOMP_GET_NOTIF_SIZES failed: "
            "Invalid argument (errno 22)")

    scope["_kernel_notif_sizes"] = broken
    with pytest.raises(scope["SeccompInstallError"],
                       match="GET_NOTIF_SIZES failed"):
        scope["_assert_notif_abi"]("x86_64")


def test_aarch64_fails_closed_before_any_kernel_call():
    scope = _load_scope(machine="aarch64")
    kernel_calls = []

    def forbidden_sizes(machine):
        kernel_calls.append(("sizes", machine))
        raise AssertionError("kernel queried for aarch64")

    class NoCtypes:
        def __getattr__(self, name):
            kernel_calls.append(("ctypes", name))
            raise AssertionError("ctypes touched for aarch64: %s" % name)

    scope["_kernel_notif_sizes"] = forbidden_sizes
    scope["ctypes"] = NoCtypes()
    with pytest.raises(scope["SeccompInstallError"]) as excinfo:
        scope["install_process_filter_notif"]()
    message = str(excinfo.value)
    assert message.startswith("seccomp-user-notif-unsupported: ")
    assert "machine aarch64 not enabled" in message
    assert kernel_calls == []

    with pytest.raises(scope["SeccompInstallError"],
                       match="seccomp-user-notif-unsupported: "):
        scope["_build_process_filter"]("aarch64", notif_exec=True)


def test_install_notif_uses_new_listener_flag():
    state = {"errno": 0, "prctl": [], "syscall": []}

    class FakeLib:
        def prctl(self, *args):
            state["prctl"].append(args)
            return 0

        def syscall(self, *args):
            state["syscall"].append(args)
            return 7

    class FakeCtypes:
        def __getattr__(self, name):
            if name == "CDLL":
                return lambda *a, **k: FakeLib()
            if name == "set_errno":
                return lambda value: state.__setitem__("errno", value)
            if name == "get_errno":
                return lambda: state["errno"]
            return getattr(ctypes, name)

    scope = _load_scope(machine="x86_64", ctypes_module=FakeCtypes())
    scope["_kernel_notif_sizes"] = lambda machine: (80, 24, 64)
    listener = scope["install_process_filter_notif"]()
    assert listener == 7
    assert state["prctl"] == [(38, 1, 0, 0, 0)]
    assert len(state["syscall"]) == 1
    args = [getattr(arg, "value", arg) for arg in state["syscall"][0][:3]]
    assert args == [317, 1, 8]


# --- filter builder policy --------------------------------------------------


@pytest.mark.parametrize("machine", ["x86_64", "aarch64"])
def test_builder_prlimit_write_policy_is_cpu_only(machine):
    numbers = NUMBERS[machine]
    arch = ARCH[machine]
    scope = _load_scope(machine=machine)
    assert scope["PRLIMIT_WRITE_RESOURCES"] == (0,)
    for deny_exec in (True, False):
        program = scope["_build_process_filter"](machine, deny_exec)
        prlimit = numbers["prlimit64"]
        assert _run_filter(program, arch, prlimit, (0, 0, 1)) == scope["ALLOW"]
        assert _run_filter(program, arch, prlimit, (0, 6, 1)) == scope["DENY"]
        assert _run_filter(program, arch, prlimit, (0, 7, 0)) == scope["ALLOW"]
        assert _run_filter(program, arch, prlimit, (0, 7, 1)) == scope["DENY"]
        assert _run_filter(program, arch, prlimit, (1, 6, 1)) == scope["DENY"]


@pytest.mark.parametrize("machine", ["x86_64", "aarch64"])
def test_builder_setrlimit_write_policy_is_cpu_only(machine):
    scope = _load_scope(machine=machine)
    assert scope["SETRLIMIT"] == {"x86_64": 160, "aarch64": 164}
    assert NUMBERS[machine]["setrlimit"] == scope["SETRLIMIT"][machine]
    setrlimit = NUMBERS[machine]["setrlimit"]
    arch = ARCH[machine]
    assert scope["PRLIMIT_WRITE_RESOURCES"] == (0,)
    modes = [(True, False), (False, False)]
    if machine == "x86_64":
        modes.append((False, True))
    for deny_exec, notif_exec in modes:
        program = scope["_build_process_filter"](machine, deny_exec, notif_exec)
        assert _run_filter(program, arch, setrlimit, (0,)) == scope["ALLOW"]
        for resource in (1, 4, 6, 7, 9):
            assert _run_filter(program, arch, setrlimit,
                               (resource,)) == scope["DENY"], resource


def test_builder_notif_exec_rules_x86_64():
    scope = _load_scope(machine="x86_64")
    arch = ARCH["x86_64"]
    notif = scope["_build_process_filter"]("x86_64", notif_exec=True)
    strict = scope["_build_process_filter"]("x86_64", deny_exec=True)

    assert _run_filter(notif, arch, 59) == scope["SECCOMP_RET_USER_NOTIF"]
    assert _run_filter(notif, arch, 322) == scope["DENY"]
    assert _run_filter(notif, arch, 57) == scope["DENY"]
    assert _run_filter(notif, arch, 58) == scope["DENY"]
    assert _run_filter(notif, arch, 56, (0,)) == scope["DENY"]
    assert _run_filter(notif, arch, 56, (17,)) == scope["DENY"]
    # Strict allow-list: CLONE_THREAD with an exit signal is no longer allowed.
    assert _run_filter(notif, arch, 56, (0x00010000 | 17,)) == scope["DENY"]
    assert _run_filter(notif, arch, 56, (0x00010000 << 32,)) == scope["DENY"]
    pthread_flags = (0x00000100 | 0x00000200 | 0x00000400 | 0x00000800
                     | 0x00010000 | 0x00040000 | 0x00080000
                     | 0x00100000 | 0x00200000)
    assert _run_filter(notif, arch, 56, (pthread_flags,)) == scope["ALLOW"]
    for flag in (0x00000080, 0x00020000, 0x02000000, 0x04000000,
                 0x08000000, 0x10000000, 0x20000000, 0x40000000):
        assert _run_filter(notif, arch, 56, (pthread_flags | flag,)) == scope["DENY"]
    namespace_mount = scope["NAMESPACE_MOUNT_SYSCALLS"]
    for name in ("unshare", "setns", "mount", "umount2", "pivot_root", "chroot",
                 "open_tree", "move_mount", "fsopen", "fsconfig", "fsmount",
                 "fspick", "mount_setattr"):
        assert _run_filter(notif, arch, namespace_mount[name]["x86_64"]) == scope["DENY"], name
    assert _run_filter(notif, arch, 435) == scope["ENOSYS_RET"]
    assert _run_filter(notif, arch, 302, (0, 6, 1)) == scope["DENY"]
    assert _run_filter(notif, arch, 302, (0, 0, 1)) == scope["ALLOW"]
    assert _run_filter(notif, arch, 59, ()) == scope["SECCOMP_RET_USER_NOTIF"]
    assert _run_filter(notif, ARCH["aarch64"], 59) == scope["DENY"]
    assert _run_filter(strict, arch, 59) == scope["DENY"]

    with pytest.raises(scope["SeccompInstallError"],
                       match="mutually exclusive"):
        scope["_build_process_filter"]("x86_64", deny_exec=True,
                                       notif_exec=True)


# --- notification parsing, send, id check -----------------------------------


def test_parse_notif_rejects_bad_length_and_flags():
    scope = _load_scope()
    raw = _notif_bytes(scope, nr=59, arch=ARCH["x86_64"])
    req = scope["_parse_notif"](raw)
    assert req.data.nr == 59
    assert req.data.arch == ARCH["x86_64"]
    assert req.pid == 4242
    with pytest.raises(scope["_NotifAbort"]):
        scope["_parse_notif"](raw[:-1])
    flagged = _notif_bytes(scope, nr=59, arch=ARCH["x86_64"], flags=1)
    with pytest.raises(scope["_NotifAbort"]):
        scope["_parse_notif"](flagged)


def test_notif_send_packs_response_and_validates():
    scope = _load_scope()
    ioctls = []

    def fake_ioctl(fd, request, buf):
        raw = bytes(buf)
        ioctls.append((fd, request, raw))
        return 0

    scope["_notif_ioctl"] = fake_ioctl
    assert scope["_notif_send"](9, 0x1122334455667788, val=0, error=-errno.EPERM,
                                flags=0) is None
    assert len(ioctls) == 1
    fd, request, raw = ioctls[0]
    assert fd == 9
    assert request == 0xC0182101
    notif_id, val, error, flags = struct.unpack("<Qqii", raw)
    assert (notif_id, val, error, flags) == (0x1122334455667788, 0, -1, 0)

    ioctls.clear()
    assert scope["_notif_send"](9, 1, val=5, error=0, flags=1) is None
    _, _, raw = ioctls[0]
    assert struct.unpack("<Qqii", raw)[1:] == (5, 0, 1)

    ioctls.clear()
    with pytest.raises(scope["_NotifAbort"]):
        scope["_notif_send"](9, 1, error=errno.EPERM, flags=0)
    with pytest.raises(scope["_NotifAbort"]):
        scope["_notif_send"](9, 1, error=-errno.EPERM, flags=1)
    with pytest.raises(scope["_NotifAbort"]):
        scope["_notif_send"](9, 1, error=0, flags=2)
    assert ioctls == []

    attempts = []

    def eintr_then_fail(fd, request, buf):
        attempts.append(request)
        raise OSError(errno.EAGAIN, "Would block")

    scope["_notif_ioctl"] = eintr_then_fail
    assert scope["_notif_send"](9, 1) == "send failed: %s (errno %d)" % (
        os.strerror(errno.EAGAIN), errno.EAGAIN)
    assert len(attempts) == 1


def test_notif_recv_retries_eintr_and_maps_enoent():
    scope = _load_scope()
    raw = _notif_bytes(scope, nr=59, arch=ARCH["x86_64"])
    calls = {"n": 0}

    def transmit_after_eintr(fd, request, buf):
        calls["n"] += 1
        assert request == 0xC0502100
        if calls["n"] < 3:
            raise OSError(errno.EINTR, os.strerror(errno.EINTR))
        ctypes.memmove(ctypes.addressof(buf), raw, 80)
        return 0

    scope["_notif_ioctl"] = transmit_after_eintr
    assert scope["_notif_recv"](5) == raw
    assert calls["n"] == 3

    def enoent(fd, request, buf):
        raise OSError(errno.ENOENT, os.strerror(errno.ENOENT))

    scope["_notif_ioctl"] = enoent
    assert scope["_notif_recv"](5) is None

    def hard_error(fd, request, buf):
        raise OSError(errno.EINVAL, os.strerror(errno.EINVAL))

    scope["_notif_ioctl"] = hard_error
    with pytest.raises(scope["_NotifAbort"]):
        scope["_notif_recv"](5)


def test_notif_id_valid_maps_enoent_to_false():
    scope = _load_scope()
    seen = []

    def ok(fd, request, buf):
        seen.append((fd, request, bytes(buf)))
        return 0

    scope["_notif_ioctl"] = ok
    assert scope["_notif_id_valid"](4, 0x1122334455667788) is True
    assert seen == [(4, 0x40082102, struct.pack("Q", 0x1122334455667788))]

    def enoent(fd, request, buf):
        raise OSError(errno.ENOENT, os.strerror(errno.ENOENT))

    scope["_notif_ioctl"] = enoent
    assert scope["_notif_id_valid"](4, 1) is False


# --- relay state machine ----------------------------------------------------


def test_handle_notification_state_machine():
    arch = ARCH["x86_64"]
    notif_id = 0x1122334455667788
    scope = _handler_scope([])
    initial = scope["STATE_INITIAL_EXEC_PENDING"]
    in_flight = scope["STATE_CONTINUE_IN_FLIGHT"]
    deny_all = scope["STATE_DENY_ALL"]
    aborted = scope["STATE_ABORTED"]

    good = scope["_parse_notif"](
        _notif_bytes(scope, nr=59, arch=arch, pid=4242, notif_id=notif_id))

    sends = []
    scope = _handler_scope(sends)
    state, err = scope["_handle_notification"](
        initial, good, 7, 4242, "x86_64")
    assert (state, err) == (deny_all, None)
    assert sends == [{"fd": 7, "id": notif_id, "val": 0, "error": 0,
                      "flags": scope["SECCOMP_USER_NOTIF_FLAG_CONTINUE"]}]

    for bad in (
        scope["_parse_notif"](_notif_bytes(scope, nr=59, arch=arch, pid=9999)),
        scope["_parse_notif"](_notif_bytes(scope, nr=60, arch=arch, pid=4242)),
        scope["_parse_notif"](_notif_bytes(scope, nr=59, arch=ARCH["aarch64"],
                                           pid=4242)),
    ):
        sends = []
        scope = _handler_scope(sends)
        state, err = scope["_handle_notification"](
            initial, bad, 7, 4242, "x86_64")
        assert state == aborted
        assert err
        assert len(sends) == 1 and sends[0]["error"] == -errno.EPERM
        assert sends[0]["flags"] == 0

    sends = []
    scope = _handler_scope(sends, id_valid=False)
    state, err = scope["_handle_notification"](
        initial, good, 7, 4242, "x86_64")
    assert state == aborted
    assert sends == []

    sends = []
    scope = _handler_scope(sends)
    state, err = scope["_handle_notification"](
        in_flight, good, 7, 4242, "x86_64")
    assert state == aborted
    assert len(sends) == 1 and sends[0]["error"] == -errno.EPERM

    sends = []
    scope = _handler_scope(sends)
    later = scope["_parse_notif"](
        _notif_bytes(scope, nr=59, arch=arch, pid=77, notif_id=99))
    state, err = scope["_handle_notification"](deny_all, later, 7, 4242, "x86_64")
    assert (state, err) == (deny_all, None)
    assert sends == [{"fd": 7, "id": 99, "val": 0, "error": -errno.EPERM,
                      "flags": 0}]

    sends = []
    scope = _handler_scope(sends, id_valid=False)
    state, err = scope["_handle_notification"](deny_all, later, 7, 4242, "x86_64")
    assert (state, err) == (deny_all, None)
    assert sends == []

    sends = []
    scope = _handler_scope(sends)
    with pytest.raises(scope["_NotifAbort"]):
        scope["_handle_notification"](aborted, later, 7, 4242, "x86_64")
    assert sends == []


def test_handle_notification_send_failure_aborts():
    arch = ARCH["x86_64"]
    scope = _handler_scope([])
    req = scope["_parse_notif"](_notif_bytes(scope, nr=59, arch=arch, pid=4242))
    for state_name, expected in (
            ("STATE_INITIAL_EXEC_PENDING", "CONTINUE failed"),
            ("STATE_DENY_ALL", "DENY send failed")):
        def failing(fd, notif_id, val, error, flags):
            return "send failed: Permission denied (errno 1)"

        scope = _handler_scope(failing)
        state, err = scope["_handle_notification"](
            scope[state_name], req, 7, 4242, "x86_64")
        assert state == scope["STATE_ABORTED"]
        assert err and expected in err


def test_handle_notification_never_kills_or_closes():
    source = harness._LAUNCHER
    start = source.index("def _handle_notification")
    end = source.index("\ndef ", start + 10)
    body = source[start:end]
    for forbidden in ("os.kill", ".close(", ".terminate(", ".wait("):
        assert forbidden not in body
    arch = ARCH["x86_64"]
    scope = _handler_scope([])
    req = scope["_parse_notif"](_notif_bytes(scope, nr=59, arch=arch, pid=999))
    state, err = scope["_handle_notification"](
        scope["STATE_INITIAL_EXEC_PENDING"], req, 7, 4242, "x86_64")
    assert state == scope["STATE_ABORTED"]
    assert err


def test_worker_notif_source_contract():
    source = harness._LAUNCHER
    start = source.index("def _exec_worker_notif")
    end = source.index("\ndef ", start + 10)
    worker = source[start:end]
    assert worker.count("_single_threaded(") == 3
    assert "install_process_filter_notif()" in worker
    assert "os.execv(resolved, list(exec_argv))" in worker
    assert "execvp" not in worker
    for key in ("PQR_HANDSHAKE_FD", "PQR_RESOLVED_EXEC", "PQR_EXEC_ARGV"):
        assert key in worker
    assert "closerange(5, 65536)" in worker
    assert "STOP" not in worker

    start = source.index("def _handle_notification")
    end = source.index("\ndef ", start + 10)
    handler = source[start:end]
    assert (handler.index("state = STATE_CONTINUE_IN_FLIGHT")
            < handler.index("_notif_send(listener_fd, req.id, val=0, error=0"))
    assert "SECCOMP_USER_NOTIF_FLAG_CONTINUE" in handler
    assert "STATE_DENY_ALL" in handler

    start = source.index("def _relay_notif")
    end = source.index("\ndef ", start + 10)
    relay = source[start:end]
    assert "relay exited before a confirmed CONTINUE" in relay
    assert "_recv_listener_fd" in relay


# --- handshake truncation is rejected fail-closed ---------------------------


def _open_fd_count():
    return len(os.listdir("/proc/self/fd"))


def test_recv_listener_fd_rejects_truncated_ancillary():
    scope = _load_scope()
    scope["socket"] = socket
    scope["array"] = array
    scope["struct"] = struct
    recv = scope["_recv_listener_fd"]
    handshake_error = scope["_HandshakeError"]
    parent, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    fds = []
    try:
        # Twenty SCM_RIGHTS records exceed the receiver's _HS_CTL control
        # buffer, so the kernel sets MSG_CTRUNC and silently drops records
        # past the ones that fit; the count check alone would leak the
        # difference instead of failing closed.
        for _ in range(20):
            fds.append(os.pipe()[0])
        anc = [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", [fd]))
               for fd in fds]
        assert parent.sendmsg([b"L"], anc) == 1
        before = _open_fd_count()
        with pytest.raises(handshake_error, match="ancillary data truncated"):
            recv(child, os.getpid())
        assert _open_fd_count() == before, "leaked fds after truncated handshake"
    finally:
        parent.close()
        child.close()
        for fd in fds:
            try:
                os.close(fd)
            except OSError:
                pass


def test_recv_listener_fd_rejects_truncated_payload():
    scope = _load_scope()
    scope["socket"] = socket
    scope["array"] = array
    scope["struct"] = struct
    recv = scope["_recv_listener_fd"]
    handshake_error = scope["_HandshakeError"]
    parent, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    fd = None
    try:
        fd = os.pipe()[0]
        before = _open_fd_count()
        # A two-byte payload into recvmsg(1, ...) sets MSG_TRUNC: the same
        # truncation path as an oversized ancillary record.
        anc = [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", [fd]))]
        assert parent.sendmsg([b"LL"], anc) == 2
        with pytest.raises(handshake_error, match="payload truncated"):
            recv(child, os.getpid())
        assert _open_fd_count() == before, "leaked fds after truncated handshake"
    finally:
        parent.close()
        child.close()
        if fd is not None:
            os.close(fd)


# --- manifest and path resolution -------------------------------------------


def _manifest(workdir, *, path=None, ro_roots=None):
    return {"v": 1, "workdir": workdir,
            "path": list(path if path is not None else ["/usr/bin"]),
            "ro_roots": list(ro_roots if ro_roots is not None else ["/usr"])}


def _manifest_fail(ns, capfd):
    with pytest.raises(SystemExit) as excinfo:
        ns["_load_manifest"]()
    assert excinfo.value.code == 126
    err = capfd.readouterr().err
    assert "confined exec:" in err
    return err


def test_manifest_validation_rejects_bad_shapes(tmp_path, monkeypatch, capfd):
    ns = _load_launcher()
    workdir = tmp_path / "wd"
    workdir.mkdir()
    monkeypatch.chdir(workdir)
    wd = os.path.realpath(workdir)
    monkeypatch.delenv("PQR_CONFINED_RESOLVE", raising=False)
    assert "missing" in _manifest_fail(ns, capfd)

    bad_payloads = [
        "not json",
        json.dumps(_manifest(wd, path=[])),
        json.dumps(_manifest(wd, ro_roots=[])),
        json.dumps(_manifest(wd, path=["usr/bin"])),
        json.dumps(_manifest(wd, path=["/usr/bin/../bin"])),
        json.dumps(_manifest(wd, path=["/tmp"])),
        json.dumps(_manifest(wd, path=["/opt"])),
        json.dumps(_manifest(wd, path=[wd])),
        json.dumps(_manifest(wd, ro_roots=["/"])),
        json.dumps(_manifest("/", path=["/usr/bin"])),
        json.dumps(dict(_manifest(wd), v=2)),
        json.dumps(dict(_manifest(wd), extra=1)),
        '{"v": 1, "workdir": "%s", "path": ["/usr/bin"], '
        '"ro_roots": ["/usr"], "workdir": "%s"}' % (wd, wd),
    ]
    for raw in bad_payloads:
        monkeypatch.setenv("PQR_CONFINED_RESOLVE", raw)
        _manifest_fail(ns, capfd)

    monkeypatch.setenv("PQR_CONFINED_RESOLVE", json.dumps(_manifest(wd)))
    assert ns["_load_manifest"]() == {"workdir": wd, "path": ["/usr/bin"],
                                      "ro_roots": ["/usr"]}
    assert "PQR_CONFINED_RESOLVE" not in os.environ


def test_resolve_exec_allows_workdir_relative_absolute_and_bare_name(
        tmp_path, monkeypatch, capfd):
    ns = _load_launcher()
    workdir = tmp_path / "wd"
    workdir.mkdir()
    monkeypatch.chdir(workdir)
    wd = os.path.realpath(workdir)
    probe = workdir / "probe"
    probe.write_text("#!/usr/bin/python3\nprint('ok')\n", encoding="utf-8")
    os.chmod(probe, 0o755)
    manifest = ns["_validate_manifest"](_manifest(wd))
    resolved = os.path.realpath(probe)

    assert ns["_resolve_exec"](manifest, ["./probe"]) == resolved
    assert ns["_resolve_exec"](manifest, [str(probe)]) == resolved
    bare = ns["_resolve_exec"](manifest, ["python3"])
    assert bare == os.path.realpath("/usr/bin/python3")
    assert os.path.basename(bare).startswith("python3")

    noexec = workdir / "noexec"
    noexec.write_text("#!/usr/bin/python3\n", encoding="utf-8")
    os.chmod(noexec, 0o644)
    subdir = workdir / "subdir"
    subdir.mkdir()
    escape = workdir / "escape"
    os.symlink("/usr/bin/python3", escape)
    for argv in ([], [""], ["no-such-binary-pqr"], ["./missing"],
                 ["./noexec"], ["./subdir"], ["a\u0000b"]):
        with pytest.raises(SystemExit) as excinfo:
            ns["_resolve_exec"](manifest, argv)
        assert excinfo.value.code == 126
        err = capfd.readouterr().err
        assert "confined exec:" in err
    with pytest.raises(SystemExit) as excinfo:
        ns["_resolve_exec"](manifest, ["./escape"])
    assert excinfo.value.code == 126
    assert "escapes workdir" in capfd.readouterr().err


def test_resolve_exec_rejects_wrappers_and_bad_shebangs(
        tmp_path, monkeypatch, capfd):
    ns = _load_launcher()
    workdir = tmp_path / "wd"
    workdir.mkdir()
    monkeypatch.chdir(workdir)
    wd = os.path.realpath(workdir)
    manifest = ns["_validate_manifest"](_manifest(wd))

    scripts = {
        "env_script": "#!/usr/bin/env python3\nprint('x')\n",
        "sh_script": "#!/bin/sh\nexit 0\n",
        "rel_shebang": "#!python3\nprint('x')\n",
        "python_script": "#!/usr/bin/python3\nprint('x')\n",
    }
    for name, body in scripts.items():
        path = workdir / name
        path.write_text(body, encoding="utf-8")
        os.chmod(path, 0o755)

    assert ns["_resolve_exec"](manifest, ["./python_script"]) == os.path.realpath(
        workdir / "python_script")
    for argv in (["./env_script"], ["./sh_script"], ["./rel_shebang"],
                 ["/usr/bin/env"], ["bash"]):
        with pytest.raises(SystemExit) as excinfo:
            ns["_resolve_exec"](manifest, argv)
        assert excinfo.value.code == 126
        assert "confined exec:" in capfd.readouterr().err


def test_relay_notif_resolution_failure_spawns_no_worker(
        tmp_path, monkeypatch, capfd):
    ns = _load_launcher()
    workdir = tmp_path / "wd"
    workdir.mkdir()
    monkeypatch.chdir(workdir)
    wd = os.path.realpath(workdir)
    touched = []

    class Guard:
        def __getattr__(self, name):
            def boom(*args, **kwargs):
                touched.append(name)
                raise AssertionError("worker path reached before resolution")
            return boom

    class GuardSubprocess:
        Popen = staticmethod(Guard().__getattr__("Popen"))

    class GuardSocket:
        socketpair = staticmethod(Guard().__getattr__("socketpair"))

    ns["_harden"] = lambda: None
    ns["subprocess"] = GuardSubprocess()
    ns["socket"] = GuardSocket()

    monkeypatch.setenv("PQR_CONFINED_RESOLVE", json.dumps(_manifest(wd)))
    with pytest.raises(SystemExit) as excinfo:
        ns["_relay_notif"](["bash", "-c", "true"])
    assert excinfo.value.code == 126
    assert "confined exec:" in capfd.readouterr().err
    assert touched == []

    monkeypatch.delenv("PQR_CONFINED_RESOLVE", raising=False)
    with pytest.raises(SystemExit) as excinfo:
        ns["_relay_notif"](["python3", "probe.py"])
    assert excinfo.value.code == 126
    assert "confined exec:" in capfd.readouterr().err
    assert touched == []
