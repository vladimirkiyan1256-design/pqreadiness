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
MIN_BUILD_MEMORY_MB = 1024
MAX_COMMAND_MEMORY_MB = 4096
DEFAULT_FILE_MB = 8
PAYLOAD_PREFIX = "PQR_PROBE_PAYLOAD_V1:"
MAX_PAYLOAD_BYTES = 1024 * 1024
MAX_STDOUT_BYTES = 1024 * 1024
MAX_BUILD_OUTPUT_BYTES = 256 * 1024
MAX_STDERR_BYTES = 64 * 1024
OBSERVATIONS_INTEGRITY = "untrusted-worker"
PROTOCOL_FD = 3
RELAY_FLAG = "--pqr-relay"
CONFINE_FLAG = "--pqr-confine"
TRUSTED_MOUNT = "/run/pqr-trusted"
TRUSTED_LAUNCHER = TRUSTED_MOUNT + "/_pqr_launch.py"
TRUSTED_SUPERVISOR = TRUSTED_MOUNT + "/_pqr_supervisor.py"

# Installed before the target module: no sockets, a fixed seed, and a single
# place that writes the machine-readable observation frame.  Trusted launcher,
# relay and supervisor code live in a separate read-only mount at
# TRUSTED_MOUNT, never in the writable workdir; the workdir only holds the
# untrusted target.  Both the probe target and the generated program run phase
# go through the confined relay: the worker gets a seccomp USER_NOTIF filter
# on execve, the trusted relay grants exactly one CONTINUE for the initial
# execve and then denies every later execve.  In the probe path the trusted
# supervisor is the outer process: it runs the relay from TRUSTED_MOUNT against
# the untrusted probe and re-envelopes the relay's payload on its stdout; the
# probe receives fd 3 as the relay protocol pipe.  The generated program build
# phase is a separate boundary: it runs the compiler in bwrap with the same
# read-only trusted mount, but without the seccomp USER_NOTIF confinement, so
# build artifacts are untrusted inputs to the separately confined run phase.
# The untrusted child never owns the supervisor's protocol descriptor, and the
# payload field "supervisor" is reserved: the supervisor strips it from every
# child payload before forming its own frame.  Direct use of this preamble
# without the supervisor falls back to fd 3 for the payload.  The seccomp
# filter allows only pthread-style clone(2) threads (allow-listed flags with
# CLONE_THREAD), fails clone3(2) with ENOSYS, and denies the namespace/mount
# syscalls (unshare, setns, mount, umount2, pivot_root, chroot and the
# open_tree..mount_setattr family) with EPERM on every pinned architecture.
_SECCOMP_SOURCE = r'''
DENY = 0x00050001
ENOSYS_RET = 0x00050026
ALLOW = 0x7FFF0000
PR_SET_NO_NEW_PRIVS = 38
PR_SET_DUMPABLE = 4
SECCOMP_SET_MODE_FILTER = 1
SECCOMP_FILTER_FLAG_TSYNC = 1
SECCOMP_FILTER_FLAG_NEW_LISTENER = 8
SECCOMP_GET_NOTIF_SIZES = 3
SECCOMP_RET_USER_NOTIF = 0x7FC00000
SECCOMP_USER_NOTIF_FLAG_CONTINUE = 1
NOTIF_MACHINES = ("x86_64",)
CLONE_THREAD = 0x00010000
# Only ordinary pthread-style threads are allowed through clone(2): the flags
# must include CLONE_THREAD, must not carry an exit signal (low byte) or any
# CLONE_NEW* namespace flag, and the high 32 bits must be zero.  Every bit
# outside CLONE_THREAD_ALLOWED is denied (fail-closed allow-list).
CLONE_THREAD_ALLOWED = (
    0x00000100   # CLONE_VM
    | 0x00000200  # CLONE_FS
    | 0x00000400  # CLONE_FILES
    | 0x00000800  # CLONE_SIGHAND
    | 0x00010000  # CLONE_THREAD
    | 0x00040000  # CLONE_SYSVSEM
    | 0x00080000  # CLONE_SETTLS
    | 0x00100000  # CLONE_PARENT_SETTID
    | 0x00200000  # CLONE_CHILD_CLEARTID
    | 0x01000000  # CLONE_CHILD_SETTID
)
CLONE_NAMESPACE_FLAGS = (
    0x00000080   # CLONE_NEWTIME
    | 0x00020000  # CLONE_NEWNS
    | 0x02000000  # CLONE_NEWCGROUP
    | 0x04000000  # CLONE_NEWUTS
    | 0x08000000  # CLONE_NEWIPC
    | 0x10000000  # CLONE_NEWUSER
    | 0x20000000  # CLONE_NEWPID
    | 0x40000000  # CLONE_NEWNET
)
CLONE_FORBIDDEN = 0xFFFFFFFF & ~CLONE_THREAD_ALLOWED
NAMESPACE_MOUNT_SYSCALLS = {
    "unshare": {"x86_64": 272, "aarch64": 97},
    "setns": {"x86_64": 308, "aarch64": 268},
    "mount": {"x86_64": 165, "aarch64": 40},
    "umount2": {"x86_64": 166, "aarch64": 39},
    "pivot_root": {"x86_64": 155, "aarch64": 41},
    "chroot": {"x86_64": 161, "aarch64": 51},
    "open_tree": {"x86_64": 428, "aarch64": 428},
    "move_mount": {"x86_64": 429, "aarch64": 429},
    "fsopen": {"x86_64": 430, "aarch64": 430},
    "fsconfig": {"x86_64": 431, "aarch64": 431},
    "fsmount": {"x86_64": 432, "aarch64": 432},
    "fspick": {"x86_64": 433, "aarch64": 433},
    "mount_setattr": {"x86_64": 442, "aarch64": 442},
}
BLOCKED = {
    "x86_64": (62, 101, 129, 200, 234, 297, 310, 311, 424),
    "aarch64": (117, 129, 130, 131, 138, 240, 270, 271, 424),
}
PRLIMIT64 = {"x86_64": 302, "aarch64": 261}
SETRLIMIT = {"x86_64": 160, "aarch64": 164}
ARCH = {"x86_64": 0xC000003E, "aarch64": 0xC00000B7}
SECCOMP_SYSCALL = {"x86_64": 317, "aarch64": 277}
CLONE_SYSCALL = {"x86_64": 56, "aarch64": 220}
CLONE3_SYSCALL = {"x86_64": 435, "aarch64": 435}
EXECVE_SYSCALL = {"x86_64": 59, "aarch64": 221}
EXECVEAT_SYSCALL = {"x86_64": 322, "aarch64": 281}
FORK_SYSCALL = {"x86_64": 57, "aarch64": None}
VFORK_SYSCALL = {"x86_64": 58, "aarch64": None}
PRLIMIT_WRITE_RESOURCES = (0,)

class SeccompInstallError(OSError):
    pass

def _namespace_mount_numbers(machine):
    # Refuse to build a filter that silently skips a boundary syscall the
    # platform does not map: absence of a pinned number is fail-closed.
    numbers = []
    for name in sorted(NAMESPACE_MOUNT_SYSCALLS):
        number = NAMESPACE_MOUNT_SYSCALLS[name].get(machine)
        if number is None:
            raise SeccompInstallError(
                "namespace/mount boundary syscall %s is not pinned for %s" % (name, machine))
        numbers.append(number)
    return tuple(numbers)

def _build_process_filter(machine, deny_exec=False, notif_exec=False):
    native_arch = ARCH.get(machine)
    prlimit = PRLIMIT64.get(machine)
    setrlimit = SETRLIMIT.get(machine)
    clone = CLONE_SYSCALL.get(machine)
    if native_arch is None or prlimit is None or setrlimit is None or clone is None:
        raise SeccompInstallError(
            "unsupported architecture for process filter: %s" % machine)
    if deny_exec and notif_exec:
        raise SeccompInstallError("deny_exec and notif_exec are mutually exclusive")
    if notif_exec and machine not in NOTIF_MACHINES:
        raise SeccompInstallError(
            "seccomp-user-notif-unsupported: machine %s not enabled "
            "(x86_64-only until the aarch64 acceptance run)" % machine)
    if not (CLONE_THREAD_ALLOWED & CLONE_THREAD):
        raise SeccompInstallError("clone allow-list must require CLONE_THREAD")
    if CLONE_THREAD_ALLOWED & CLONE_NAMESPACE_FLAGS:
        raise SeccompInstallError("clone allow-list must not include a namespace flag")
    namespace_mount = _namespace_mount_numbers(machine)
    ops = []
    labels = {}
    def label(name):
        if name in labels:
            raise SeccompInstallError("duplicate filter label: %s" % name)
        labels[name] = len(ops)
    def emit(code, k=0, jt=0, jf=0):
        ops.append([code, k, jt, jf])
    def deny_syscall(number):
        emit(0x15, number, jt=0, jf=1)
        emit(0x06, DENY)
    # seccomp_data: nr at 0, arch at 4, args[i] u64 at 16 + 8*i.
    emit(0x20, 4)                                    # load arch
    emit(0x15, native_arch, jt="arch_ok", jf="deny")
    label("arch_ok")
    emit(0x20, 0)                                    # load nr
    emit(0x35, 0x40000000, jt=0, jf=1)               # x32/high nr -> DENY
    emit(0x06, DENY)
    emit(0x15, prlimit, jt="prlimit", jf="not_prlimit")
    label("prlimit")
    emit(0x20, 16)                                   # args[0] low: pid
    emit(0x15, 0, jt="pr_pid_ok", jf="deny")
    label("pr_pid_ok")
    emit(0x20, 24)                                   # args[1] low: resource
    for resource in PRLIMIT_WRITE_RESOURCES:
        emit(0x15, resource, jt="allow", jf=0)
    emit(0x20, 32)                                   # args[2] low: new_limit
    emit(0x15, 0, jt="pr_low_zero", jf="deny")
    label("pr_low_zero")
    emit(0x20, 36)                                   # args[2] high: new_limit
    emit(0x15, 0, jt="allow", jf="deny")
    label("not_prlimit")
    emit(0x15, setrlimit, jt="setrlimit_self", jf="not_setrlimit")
    label("setrlimit_self")
    emit(0x20, 16)                                   # args[0] low: resource
    for resource in PRLIMIT_WRITE_RESOURCES:
        emit(0x15, resource, jt="allow", jf=0)
    emit(0x06, DENY)
    label("not_setrlimit")
    emit(0x15, clone, jt="clone_check", jf="not_clone")
    label("clone_check")
    emit(0x20, 20)                                   # clone flags high word
    emit(0x15, 0, jt="clone_high_ok", jf="deny")
    label("clone_high_ok")
    emit(0x20, 16)                                   # clone flags low word
    emit(0x45, CLONE_THREAD, jt="clone_thread", jf="deny")
    label("clone_thread")
    emit(0x45, CLONE_FORBIDDEN, jt="deny", jf="clone_thread_ok")
    label("clone_thread_ok")
    emit(0x06, ALLOW)
    label("not_clone")
    emit(0x15, CLONE3_SYSCALL[machine], jt="clone3", jf="not_clone3")
    label("clone3")
    # clone3(2) carries its flags in a userspace struct seccomp cannot inspect
    # for every ABI; failing with ENOSYS is the fail-closed answer and leaves
    # callers on clone(2), whose flags are checked above.
    emit(0x06, ENOSYS_RET)
    label("not_clone3")
    deny_syscall(EXECVEAT_SYSCALL[machine])
    if deny_exec:
        deny_syscall(EXECVE_SYSCALL[machine])
    elif notif_exec:
        emit(0x15, EXECVE_SYSCALL[machine], jt="notif_exec", jf="not_execve")
        label("notif_exec")
        emit(0x06, SECCOMP_RET_USER_NOTIF)
        label("not_execve")
    fork = FORK_SYSCALL.get(machine)
    vfork = VFORK_SYSCALL.get(machine)
    if fork is not None:
        deny_syscall(fork)
    if vfork is not None:
        deny_syscall(vfork)
    for number in BLOCKED[machine]:
        deny_syscall(number)
    for number in namespace_mount:
        deny_syscall(number)
    label("allow")
    emit(0x06, ALLOW)
    label("deny")
    emit(0x06, DENY)
    resolved = []
    for index, (code, k, jt, jf) in enumerate(ops):
        values = []
        for jump in (jt, jf):
            if isinstance(jump, str):
                if jump not in labels:
                    raise SeccompInstallError("unknown filter label: %s" % jump)
                offset = labels[jump] - index - 1
            else:
                offset = jump
            if not 0 <= offset <= 255:
                raise SeccompInstallError("filter jump out of range")
            values.append(offset)
        resolved.append((code, values[0], values[1], k))
    return resolved

def install_process_filter(deny_exec):
    machine = platform.machine()
    code = _build_process_filter(machine, deny_exec)
    seccomp_nr = SECCOMP_SYSCALL.get(machine)
    if seccomp_nr is None:
        raise SeccompInstallError(
            "unsupported architecture for seccomp install: %s" % machine)
    class Filter(ctypes.Structure):
        _fields_ = [("code", ctypes.c_ushort), ("jt", ctypes.c_ubyte),
                    ("jf", ctypes.c_ubyte), ("k", ctypes.c_uint)]
    class Program(ctypes.Structure):
        _fields_ = [("len", ctypes.c_ushort),
                    ("filter", ctypes.POINTER(Filter))]
    array = (Filter * len(code))(*[Filter(c, jt, jf, k)
                                   for c, jt, jf, k in code])
    program = Program(len(code), array)
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        ctypes.set_errno(0)
        no_new_privs = libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)
        if no_new_privs != 0:
            err = ctypes.get_errno()
            raise SeccompInstallError(
                err, "PR_SET_NO_NEW_PRIVS failed: %s" % os.strerror(err))
        ctypes.set_errno(0)
        installed = libc.syscall(seccomp_nr, SECCOMP_SET_MODE_FILTER,
                                 SECCOMP_FILTER_FLAG_TSYNC,
                                 ctypes.byref(program))
        if installed != 0:
            err = ctypes.get_errno()
            if err:
                raise SeccompInstallError(
                    err, "seccomp(TSYNC) filter failed: %s" % os.strerror(err))
            raise SeccompInstallError(
                "seccomp(TSYNC) filter failed: kernel returned %d" % installed)
    except (AttributeError, OSError) as exc:
        if isinstance(exc, SeccompInstallError):
            raise
        raise SeccompInstallError("seccomp install failed: %s" % exc)
    return 0

# ---- seccomp USER_NOTIF ABI, builder and notification helpers ----
import array, errno, socket, stat, struct

_IOC_WRITE = 1
_IOC_READ = 2
_IOC_DIRSHIFT = 30
_IOC_SIZESHIFT = 16
_IOC_TYPESHIFT = 8
_IOC_NRSHIFT = 0

_HAVE_CTYPES_STRUCT = all(hasattr(ctypes, name) for name in (
    "Structure", "POINTER", "sizeof", "c_int", "c_uint", "c_uint16",
    "c_uint32", "c_uint64", "c_int32", "c_int64"))

if _HAVE_CTYPES_STRUCT:
    class _SeccompData(ctypes.Structure):
        _fields_ = [("nr", ctypes.c_int),
                    ("arch", ctypes.c_uint32),
                    ("instruction_pointer", ctypes.c_uint64),
                    ("args", ctypes.c_uint64 * 6)]

    class _SeccompNotif(ctypes.Structure):
        _fields_ = [("id", ctypes.c_uint64),
                    ("pid", ctypes.c_uint32),
                    ("flags", ctypes.c_uint32),
                    ("data", _SeccompData)]

    class _SeccompNotifResp(ctypes.Structure):
        _fields_ = [("id", ctypes.c_uint64),
                    ("val", ctypes.c_int64),
                    ("error", ctypes.c_int32),
                    ("flags", ctypes.c_uint32)]

    class _SeccompNotifSizes(ctypes.Structure):
        _fields_ = [("notif", ctypes.c_uint16),
                    ("resp", ctypes.c_uint16),
                    ("data", ctypes.c_uint16)]

    _SECCOMP_NOTIF_SIZE = ctypes.sizeof(_SeccompNotif)
    _SECCOMP_NOTIF_RESP_SIZE = ctypes.sizeof(_SeccompNotifResp)
    _SECCOMP_DATA_SIZE = ctypes.sizeof(_SeccompData)
else:
    _SECCOMP_NOTIF_SIZE = 80
    _SECCOMP_NOTIF_RESP_SIZE = 24
    _SECCOMP_DATA_SIZE = 64
_SECCOMP_ID_VALID_SIZE = 8

def _ioc(direction, ctype, nr, size):
    return ((direction << _IOC_DIRSHIFT) | (size << _IOC_SIZESHIFT)
            | (ord(ctype) << _IOC_TYPESHIFT) | (nr << _IOC_NRSHIFT))

SECCOMP_IOCTL_NOTIF_RECV = _ioc(_IOC_WRITE | _IOC_READ, "!", 0, _SECCOMP_NOTIF_SIZE)
SECCOMP_IOCTL_NOTIF_SEND = _ioc(_IOC_WRITE | _IOC_READ, "!", 1, _SECCOMP_NOTIF_RESP_SIZE)
SECCOMP_IOCTL_NOTIF_ID_VALID = _ioc(_IOC_WRITE, "!", 2, _SECCOMP_ID_VALID_SIZE)

class _NotifAbort(Exception):
    pass

STATE_INITIAL_EXEC_PENDING = "initial-exec-pending"
STATE_CONTINUE_IN_FLIGHT = "continue-in-flight"
STATE_DENY_ALL = "deny-all"
STATE_ABORTED = "aborted"

NOTIF_DETAIL_BLOCKED = "second-execve-blocked"

def _kernel_notif_sizes(machine):
    nr = SECCOMP_SYSCALL.get(machine)
    if nr is None or machine not in NOTIF_MACHINES:
        raise SeccompInstallError(
            "seccomp-user-notif-unsupported: machine %s not enabled "
            "(x86_64-only until the aarch64 acceptance run)" % machine)
    sizes = _SeccompNotifSizes()
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        ctypes.set_errno(0)
        rc = libc.syscall(ctypes.c_long(nr), ctypes.c_int(SECCOMP_GET_NOTIF_SIZES),
                          ctypes.c_int(0), ctypes.byref(sizes))
    except (AttributeError, OSError) as exc:
        raise SeccompInstallError(
            "seccomp-user-notif-unsupported: SECCOMP_GET_NOTIF_SIZES unavailable: %s" % exc)
    if rc != 0:
        err = ctypes.get_errno()
        raise SeccompInstallError(
            "seccomp-user-notif-unsupported: SECCOMP_GET_NOTIF_SIZES failed: %s (errno %d)"
            % (os.strerror(err), err))
    return (sizes.notif, sizes.resp, sizes.data)

def _assert_notif_abi(machine):
    if machine not in NOTIF_MACHINES:
        raise SeccompInstallError(
            "seccomp-user-notif-unsupported: machine %s not enabled "
            "(x86_64-only until the aarch64 acceptance run)" % machine)
    if not _HAVE_CTYPES_STRUCT:
        raise SeccompInstallError(
            "seccomp-user-notif-unsupported: ctypes.Structure unavailable")
    layout_ok = (
        _SECCOMP_NOTIF_SIZE == 80
        and _SECCOMP_NOTIF_RESP_SIZE == 24
        and _SECCOMP_DATA_SIZE == 64
        and ctypes.sizeof(_SeccompNotifSizes) == 6
        and _SeccompNotif.id.offset == 0
        and _SeccompNotif.pid.offset == 8
        and _SeccompNotif.flags.offset == 12
        and _SeccompNotif.data.offset == 16
        and _SeccompNotifResp.id.offset == 0
        and _SeccompNotifResp.val.offset == 8
        and _SeccompNotifResp.error.offset == 16
        and _SeccompNotifResp.flags.offset == 20
        and _SeccompData.args.offset == 16
        and _SeccompData.instruction_pointer.offset == 8
    )
    ioctl_ok = (
        SECCOMP_IOCTL_NOTIF_RECV == 0xC0502100
        and SECCOMP_IOCTL_NOTIF_SEND == 0xC0182101
        and SECCOMP_IOCTL_NOTIF_ID_VALID == 0x40082102
    )
    if not layout_ok or not ioctl_ok:
        raise SeccompInstallError(
            "seccomp-user-notif-unsupported: ABI struct layout or ioctl constants mismatch")
    sizes = _kernel_notif_sizes(machine)
    if tuple(sizes) != (80, 24, 64):
        raise SeccompInstallError(
            "seccomp-user-notif-unsupported: kernel notification sizes %r != (80, 24, 64)"
            % (tuple(sizes),))

def install_process_filter_notif():
    machine = platform.machine()
    if machine not in NOTIF_MACHINES:
        raise SeccompInstallError(
            "seccomp-user-notif-unsupported: machine %s not enabled "
            "(x86_64-only until the aarch64 acceptance run)" % machine)
    _assert_notif_abi(machine)
    code = _build_process_filter(machine, deny_exec=False, notif_exec=True)
    seccomp_nr = SECCOMP_SYSCALL.get(machine)
    if seccomp_nr is None:
        raise SeccompInstallError(
            "seccomp-user-notif-unsupported: machine %s has no seccomp syscall" % machine)
    class Filter(ctypes.Structure):
        _fields_ = [("code", ctypes.c_ushort), ("jt", ctypes.c_ubyte),
                    ("jf", ctypes.c_ubyte), ("k", ctypes.c_uint)]
    class Program(ctypes.Structure):
        _fields_ = [("len", ctypes.c_ushort),
                    ("filter", ctypes.POINTER(Filter))]
    array = (Filter * len(code))(*[Filter(c, jt, jf, k)
                                   for c, jt, jf, k in code])
    program = Program(len(code), array)
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        ctypes.set_errno(0)
        if libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
            err = ctypes.get_errno()
            raise SeccompInstallError(
                "seccomp-user-notif-unsupported: PR_SET_NO_NEW_PRIVS failed: %s (errno %d)"
                % (os.strerror(err), err))
        ctypes.set_errno(0)
        listener = libc.syscall(ctypes.c_long(seccomp_nr),
                                ctypes.c_int(SECCOMP_SET_MODE_FILTER),
                                ctypes.c_int(SECCOMP_FILTER_FLAG_NEW_LISTENER),
                                ctypes.byref(program))
        if listener < 0:
            err = ctypes.get_errno()
            raise SeccompInstallError(
                "seccomp-user-notif-unsupported: NEW_LISTENER failed: %s (errno %d)"
                % (os.strerror(err), err))
    except (AttributeError, OSError) as exc:
        if isinstance(exc, SeccompInstallError):
            raise
        raise SeccompInstallError(
            "seccomp-user-notif-unsupported: filter install failed: %s" % exc)
    return listener

def _notif_ioctl(fd, request, buf):
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        libc.ioctl.restype = ctypes.c_int
        libc.ioctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_void_p]
        ctypes.set_errno(0)
        rc = libc.ioctl(fd, request, ctypes.cast(buf, ctypes.c_void_p))
    except (AttributeError, OSError) as exc:
        raise OSError(ctypes.get_errno() or errno.EIO, "ioctl unavailable: %s" % exc)
    if rc < 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err))
    return rc

def _parse_notif(buf):
    if len(buf) != _SECCOMP_NOTIF_SIZE:
        raise _NotifAbort("RECV buffer size %d != %d" % (len(buf), _SECCOMP_NOTIF_SIZE))
    req = _SeccompNotif.from_buffer_copy(buf)
    if req.flags != 0:
        raise _NotifAbort("unsupported notification flags: %d" % req.flags)
    return req

def _notif_recv(listener_fd):
    buf = ctypes.create_string_buffer(_SECCOMP_NOTIF_SIZE)
    for _attempt in range(100):
        try:
            _notif_ioctl(listener_fd, SECCOMP_IOCTL_NOTIF_RECV, buf)
            return bytes(buf.raw[:_SECCOMP_NOTIF_SIZE])
        except OSError as exc:
            if exc.errno == errno.EINTR:
                continue
            if exc.errno == errno.ENOENT:
                return None
            raise _NotifAbort("RECV failed: %s (errno %d)" % (exc.strerror, exc.errno))
    raise _NotifAbort("RECV EINTR retry limit exceeded")

def _notif_id_valid(listener_fd, req_id):
    buf = ctypes.create_string_buffer(struct.pack("Q", req_id), _SECCOMP_ID_VALID_SIZE)
    for _attempt in range(100):
        try:
            _notif_ioctl(listener_fd, SECCOMP_IOCTL_NOTIF_ID_VALID, buf)
            return True
        except OSError as exc:
            if exc.errno == errno.EINTR:
                continue
            if exc.errno == errno.ENOENT:
                return False
            raise _NotifAbort("ID_VALID failed: %s (errno %d)" % (exc.strerror, exc.errno))
    raise _NotifAbort("ID_VALID EINTR retry limit exceeded")

def _notif_send(listener_fd, req_id, val=0, error=0, flags=0):
    if error > 0:
        raise _NotifAbort("invalid positive error response: %d" % error)
    if flags & ~SECCOMP_USER_NOTIF_FLAG_CONTINUE:
        raise _NotifAbort("invalid response flags: %d" % flags)
    if flags and error:
        raise _NotifAbort("CONTINUE combined with nonzero error")
    resp = _SeccompNotifResp()
    resp.id = req_id
    resp.val = val
    resp.error = error
    resp.flags = flags
    raw = bytes(resp)
    assert len(raw) == _SECCOMP_NOTIF_RESP_SIZE
    buf = ctypes.create_string_buffer(raw, _SECCOMP_NOTIF_RESP_SIZE)
    for _attempt in range(100):
        try:
            _notif_ioctl(listener_fd, SECCOMP_IOCTL_NOTIF_SEND, buf)
            return None
        except OSError as exc:
            if exc.errno == errno.EINTR:
                continue
            return "send failed: %s (errno %d)" % (os.strerror(exc.errno), exc.errno)
    return "send EINTR retry limit exceeded"

def _handle_notification(state, req, listener_fd, expected_tid, machine):
    if state == STATE_ABORTED:
        raise _NotifAbort("notification received after abort")
    shape_ok = (req.data.nr == EXECVE_SYSCALL.get(machine)
                and req.data.arch == ARCH.get(machine))
    id_ok = _notif_id_valid(listener_fd, req.id)
    def reject():
        if not id_ok:
            return
        try:
            _notif_send(listener_fd, req.id, val=0, error=-errno.EPERM, flags=0)
        except _NotifAbort:
            pass
    if state == STATE_INITIAL_EXEC_PENDING:
        if not shape_ok or not id_ok or req.pid != expected_tid:
            state = STATE_ABORTED
            reject()
            return state, "initial notification rejected"
        state = STATE_CONTINUE_IN_FLIGHT
        try:
            outcome = _notif_send(listener_fd, req.id, val=0, error=0,
                                  flags=SECCOMP_USER_NOTIF_FLAG_CONTINUE)
        except _NotifAbort as exc:
            outcome = str(exc)
        if outcome is not None:
            return STATE_ABORTED, "initial CONTINUE failed: %s" % outcome
        return STATE_DENY_ALL, None
    if state == STATE_CONTINUE_IN_FLIGHT:
        state = STATE_ABORTED
        reject()
        return state, "unexpected notification while CONTINUE in flight"
    if state != STATE_DENY_ALL:
        raise _NotifAbort("unknown relay state: %s" % state)
    if not id_ok:
        return state, None
    try:
        outcome = _notif_send(listener_fd, req.id, val=0, error=-errno.EPERM, flags=0)
    except _NotifAbort as exc:
        outcome = str(exc)
    if outcome is not None:
        return STATE_ABORTED, "DENY send failed: %s" % outcome
    return state, None

# ---- SCM_RIGHTS handshake helpers ----
class _HandshakeError(Exception):
    pass

_UCRED = struct.Struct("iII")
_HS_CTL = socket.CMSG_SPACE(4) + socket.CMSG_SPACE(_UCRED.size)
HANDSHAKE_TIMEOUT = 5.0
READY_MESSAGE = b"READY\n"

def _send_listener_fd(sock, listener_fd):
    payload = b"L"
    anc = [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", [listener_fd]))]
    try:
        sent = sock.sendmsg([payload], anc)
    except OSError:
        return False
    return sent == len(payload)

def _send_ready(sock):
    try:
        return sock.send(READY_MESSAGE) == len(READY_MESSAGE)
    except OSError:
        return False

def _recv_ready(sock, timeout):
    try:
        sock.settimeout(timeout)
        data = sock.recv(len(READY_MESSAGE) + 1)
    except OSError:
        return False
    return data == READY_MESSAGE

def _collect_handshake_anc(anc):
    new_fds = []
    rights_records = 0
    creds = []
    malformed_rights = 0
    unexpected = 0
    for level, ctype, cdata in anc:
        if level == socket.SOL_SOCKET and ctype == socket.SCM_RIGHTS:
            rights_records += 1
            if len(cdata) < 4 or len(cdata) % 4 != 0:
                malformed_rights += 1
                continue
            values = array.array("i")
            values.frombytes(cdata)
            for value in values:
                if value < 0:
                    malformed_rights += 1
                    continue
                new_fds.append(value)
        elif level == socket.SOL_SOCKET and ctype == socket.SCM_CREDENTIALS:
            if len(cdata) != _UCRED.size:
                malformed_rights += 1
            else:
                creds.append(_UCRED.unpack(cdata))
        else:
            unexpected += 1
    return new_fds, rights_records, creds, malformed_rights, unexpected

def _recv_listener_fd(sock, expected_pid):
    fds = []
    try:
        try:
            data, anc, flags, _address = sock.recvmsg(1, _HS_CTL)
        except OSError as exc:
            raise _HandshakeError("handshake recv failed: %s" % exc)
        (new_fds, rights_records, creds, malformed_rights,
         unexpected) = _collect_handshake_anc(anc)
        fds.extend(new_fds)
        if flags & socket.MSG_CTRUNC:
            raise _HandshakeError("handshake ancillary data truncated")
        if flags & socket.MSG_TRUNC:
            raise _HandshakeError("handshake payload truncated")
        if unexpected:
            raise _HandshakeError("unexpected handshake ancillary records: %d" % unexpected)
        if malformed_rights:
            raise _HandshakeError("malformed handshake ancillary data")
        if data == b"":
            raise _HandshakeError("handshake EOF")
        if data != b"L":
            raise _HandshakeError("unexpected handshake payload")
        if rights_records != 1 or len(fds) != 1:
            raise _HandshakeError(
                "expected exactly one listener fd (records=%d fds=%d)"
                % (rights_records, len(fds)))
        if len(creds) != 1:
            raise _HandshakeError("missing handshake credentials")
        pid, uid, gid = creds[0]
        if pid != expected_pid or uid != os.getuid() or gid != os.getgid():
            raise _HandshakeError(
                "handshake credentials mismatch: pid=%d uid=%d gid=%d expected pid=%d"
                % (pid, uid, gid, expected_pid))
        return fds.pop()
    finally:
        for fd in fds:
            try:
                os.close(fd)
            except OSError:
                pass
'''

PREAMBLE = '''\
import json, os, random, socket, subprocess, sys
import ctypes, platform

_IPC_ENV = os.environ.get("PQR_IPC_FD", "")
if _IPC_ENV:
    _CHANNEL_FD = int(_IPC_ENV)
    try:
        os.fstat(_CHANNEL_FD)
    except OSError:
        _CHANNEL_FD = -1
    try:
        os.dup2(2, 1)
    except OSError:
        pass
else:
    try:
        os.fstat(3)
    except OSError:
        os.dup2(1, 3)
        os.dup2(2, 1)
    _CHANNEL_FD = 3
try:
    os.set_inheritable(_CHANNEL_FD, False)
except (AttributeError, OSError, ValueError):
    pass
__PQR_SECCOMP_SOURCE__
try:
    install_process_filter(True)
except BaseException as _exc:
    try:
        os.write(2, ("preamble: cannot install process filter: %s\\n" % _exc).encode("utf-8", "replace"))
    except Exception:
        pass
    os._exit(70)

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
    _mem = int(_limits["memory_mb"]) * 1024 * 1024
    _file = int(_limits["file_mb"]) * 1024 * 1024
    # The process filter allows changing only RLIMIT_CPU, through both
    # prlimit64 and raw setrlimit; every other rlimit write returns EPERM.
    # RLIMIT_NPROC retains the launcher's inherited value; the launcher
    # has already applied the other limits before exec, so these are
    # best-effort.
    for _name, _value in (("RLIMIT_CPU", _cpu), ("RLIMIT_AS", _mem),
                          ("RLIMIT_FSIZE", _file), ("RLIMIT_CORE", 0)):
        if hasattr(_resource, _name):
            try:
                _resource.setrlimit(getattr(_resource, _name), (_value, _value))
            except (ValueError, OSError):
                pass
PROJECT_ROOT = os.environ["PQR_TEST_ROOT"]
sys.path.insert(0, PROJECT_ROOT)
PAYLOAD_PREFIX = "PQR_PROBE_PAYLOAD_V1:"

def _emit_payload(payload):
    if _CHANNEL_FD < 0:
        return
    text = PAYLOAD_PREFIX + json.dumps(payload, ensure_ascii=True,
                                       allow_nan=False) + "\\n"
    view = memoryview(text.encode("ascii"))
    while view:
        try:
            written = os.write(_CHANNEL_FD, view)
        except OSError:
            return
        if written <= 0:
            return
        view = view[written:]

def finish(outcome, detail="", extra=None):
    payload = {"outcome": outcome, "detail": detail}
    if extra:
        payload.update(extra)
    _emit_payload(payload)

def finish_evidence(property_id, calls, variable="", target="", detail=""):
    """Report raw probe observations over the payload channel as untrusted testimony."""
    prop = {"id": property_id}
    if variable:
        prop["variable"] = variable
    payload = {"outcome": "evidence", "detail": detail,
               "protocol": "pqreadiness-probe/2", "test_version": "1",
               "property": prop, "target": {"function": target},
               "calls": calls}
    _emit_payload(payload)
'''
PREAMBLE = PREAMBLE.replace("__PQR_SECCOMP_SOURCE__", _SECCOMP_SOURCE)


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
# Every sandbox invocation enters a new user namespace with all capability
# sets dropped (measured with bwrap 0.12.0): a root caller keeps uid 0
# (uid_map "0 0 1"), and a non-root caller keeps uid 1000, which is the
# effective inside 1000 <-> host 1000 mapping; host root (0) is unmapped and
# appears inside as 65534.  uid_map values are relative to the reader's user
# namespace: with --dev /dev bwrap nests the sandbox userns, so non-root
# reads "1000 0 1" inside the sandbox (second field relative to the
# intermediate userns) and "1000 1000 1" from the initial namespace.
# CapInh/CapPrm/CapEff/CapBnd/CapAmb are zero in both cases.  No --uid/--gid
# remap is added: workdir and trusted ownership stay unchanged while
# capabilities are gone.
SANDBOX_IDENTITY_OPTIONS = ("--unshare-user", "--cap-drop", "ALL")
_SANDBOX_AVAILABLE: bool | None = None


def _supervisor_failure(payload: dict) -> bool:
    return payload.get("outcome") == "error" and payload.get("supervisor") is True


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
        command.extend([*SANDBOX_IDENTITY_OPTIONS,
                        "--unshare-net", "--unshare-pid",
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
                if chunk is None:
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
    """Strict single-frame payload parser; the enclosed payload is untrusted
    data, including when the supervisor relays a worker frame."""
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


def _confined_manifest(workdir: Path, binds: list[Path], root: Path) -> dict[str, Any]:
    ro_roots: list[str] = []
    for src in binds:
        if src.exists() and str(src) not in ro_roots:
            ro_roots.append(str(src))
    if (root != Path("/") and workdir not in root.parents
            and root != workdir and str(root) not in ro_roots):
        ro_roots.append(str(root))
    return {
        "v": 1,
        "workdir": str(workdir),
        "path": _confined_path(workdir),
        "ro_roots": ro_roots,
    }


def _execute_probe(script: str, *, root: str | Path,
                   limits: Limits | None = None) -> Run:
    """Launch a trusted Python supervisor and an untrusted target child.

    The supervisor, launcher and relay are read from the read-only trusted
    mount (TRUSTED_MOUNT), outside the writable workdir.  The probe target is
    launched through the confined relay: it gets its seccomp USER_NOTIF filter
    on execve, the relay grants exactly one CONTINUE for the initial execve and
    then denies every later execve.  The probe writes its payload to fd 3, the
    relay protocol pipe; the trusted supervisor validates the relay's frame and
    re-envelopes it on stdout."""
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
    trusted: Path | None = None
    started = time.monotonic()
    try:
        trusted = Path(tempfile.mkdtemp(prefix="pqreadiness-trusted-")).resolve()
        (trusted / "_pqr_supervisor.py").write_text(_SUPERVISOR, encoding="utf-8")
        (trusted / "_pqr_launch.py").write_text(_LAUNCHER, encoding="utf-8")
        probe_path.write_text(PREAMBLE + "\n" + script, encoding="utf-8")
        python = _runtime_python()
        binds = list(_runspace_binds()) + _program_binds()
        env = {
            "PATH": _program_path(),
            "HOME": str(workdir),
            "TMPDIR": str(workdir),
            "LANG": "C.UTF-8",
            "LC_ALL": "C.UTF-8",
            "PYTHONHASHSEED": "0",
            "PYTHONDONTWRITEBYTECODE": "1",
            "PQR_TEST_ROOT": str(root),
            "PQR_TEST_LIMITS": json.dumps(limits.to_dict()),
            "PQR_LIMIT_CPU": str(limits.cpu_seconds),
            "PQR_LIMIT_MEM": str(limits.memory_mb),
            "PQR_LIMIT_FILE": str(limits.file_mb),
            "PQR_LIMIT_NPROC": "64",
            "PQR_CONFINED_RESOLVE": json.dumps(
                _confined_manifest(workdir, binds, root), sort_keys=True),
        }
        command = [
            binary, "--die-with-parent", "--new-session", "--clearenv",
            "--dev", "/dev", "--proc", "/proc",
            "--tmpfs", "/tmp",
            "--dir", "/run", "--dir", TRUSTED_MOUNT,
        ]
        for src in binds:
            if src.exists():
                command.extend(["--ro-bind", str(src), str(src)])
        if root != Path("/") and workdir not in root.parents and root != workdir:
            command.extend(["--ro-bind", str(root), str(root)])
        command.extend(["--ro-bind", str(trusted), TRUSTED_MOUNT])
        command.extend([
            "--bind", str(workdir), str(workdir),
            "--chdir", str(workdir),
            *SANDBOX_IDENTITY_OPTIONS,
            "--unshare-net", "--unshare-pid", "--unshare-ipc", "--unshare-uts",
        ])
        for key, value in env.items():
            command.extend(["--setenv", key, value])
        command.extend([
            "--", python, "-s", "-B", TRUSTED_SUPERVISOR,
            "--pqr-confined-relay",
            python, "-s", "-B", TRUSTED_LAUNCHER,
            RELAY_FLAG, CONFINE_FLAG,
            python, "-s", "-B", str(probe_path),
        ])
        exit_code, stdout, stderr, timed_out, oversized = _collect_process(
            command, cwd=str(workdir), timeout=limits.timeout,
            max_stdout=MAX_STDOUT_BYTES)
        finished = Run(
            timed_out=timed_out,
            exit_code=exit_code,
            stdout="",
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
            if exit_code == 0 and payload is not None and not _supervisor_failure(payload):
                finished.result = payload
            elif payload is not None and _supervisor_failure(payload):
                detail = str(payload.get("detail") or "supervisor error")
                finished.error = (detail if detail.startswith("no result")
                                  else "no result: " + detail)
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
        if trusted is not None:
            shutil.rmtree(trusted, ignore_errors=True)


def _kill(process: subprocess.Popen) -> None:
    try:
        os.killpg(os.getpgid(process.pid), signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        process.kill()


_SUPERVISOR = """\
import ctypes, json, os, platform, selectors, subprocess, sys

MAX_PAYLOAD = 1024 * 1024
PREFIX = "PQR_PROBE_PAYLOAD_V1:"
PROTOCOL_FD = 3
__PQR_SECCOMP_SOURCE__

def _become_non_dumpable():
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        ctypes.set_errno(0)
        result = libc.prctl(4, 0, 0, 0, 0)
        code = ctypes.get_errno()
    except (AttributeError, OSError) as exc:
        raise OSError("PR_SET_DUMPABLE call failed: %s" % exc)
    if result != 0:
        reason = os.strerror(code) if code else "unknown error"
        raise OSError(code, "PR_SET_DUMPABLE failed: %s" % reason)

def _install_child_filter():
    return install_process_filter(False)

def _emit(payload, fd=PROTOCOL_FD):
    try:
        text = PREFIX + json.dumps(payload, ensure_ascii=True,
                                   allow_nan=False) + "\\n"
    except (TypeError, ValueError):
        text = PREFIX + json.dumps(
            {"outcome": "error", "supervisor": True,
             "detail": "supervisor: unserializable child payload"},
            ensure_ascii=True) + "\\n"
    view = memoryview(text.encode("ascii"))
    while view:
        try:
            written = os.write(fd, view)
        except OSError:
            return
        if written <= 0:
            return
        view = view[written:]

def _error(detail, fd=PROTOCOL_FD):
    _emit({"outcome": "error", "detail": detail, "supervisor": True}, fd)

def _parse_ipc(raw):
    if not raw:
        return None, "no result: untrusted child produced no payload"
    if len(raw) > MAX_PAYLOAD:
        return None, "untrusted child payload exceeds %d bytes" % MAX_PAYLOAD
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None, "untrusted child payload is not valid UTF-8"
    if text.endswith("\\n"):
        text = text[:-1]
    if "\\n" in text or "\\r" in text:
        return None, "untrusted child payload contains extra lines"
    if not text.startswith(PREFIX):
        return None, "untrusted child payload has no frame prefix"
    try:
        value = json.loads(text[len(PREFIX):])
    except ValueError as exc:
        return None, "invalid untrusted child payload: %s" % exc
    if not isinstance(value, dict):
        return None, "untrusted child payload is not a JSON object"
    return value, ""

def _read_bounded(read_fd, process):
    data = bytearray()
    os.set_blocking(read_fd, False)
    selector = selectors.DefaultSelector()
    selector.register(read_fd, selectors.EVENT_READ)
    try:
        while True:
            events = selector.select(0.05)
            if events:
                try:
                    chunk = os.read(read_fd, 65536)
                except BlockingIOError:
                    continue
                if not chunk:
                    return bytes(data), ""
                data.extend(chunk)
                if len(data) > MAX_PAYLOAD + 1:
                    try:
                        process.kill()
                    except OSError:
                        pass
                    return bytes(data), (
                        "untrusted child payload exceeds %d bytes" % MAX_PAYLOAD)
            elif process.poll() is not None:
                while True:
                    try:
                        chunk = os.read(read_fd, 65536)
                    except BlockingIOError:
                        chunk = b""
                    if not chunk:
                        return bytes(data), ""
                    data.extend(chunk)
                    if len(data) > MAX_PAYLOAD + 1:
                        return bytes(data), (
                            "untrusted child payload exceeds %d bytes"
                            % MAX_PAYLOAD)
    finally:
        selector.close()

def _main_confined_relay(argv):
    if len(argv) < 3:
        _error("supervisor: missing confined relay command", 1)
        return 0
    try:
        _become_non_dumpable()
    except (AttributeError, OSError) as exc:
        _error("supervisor: cannot become non-dumpable: %s" % exc, 1)
        return 0
    env = dict(os.environ)
    env.pop("PQR_IPC_FD", None)
    env.pop("PQR_HANDSHAKE_FD", None)
    try:
        process = subprocess.Popen(
            list(argv[2:]), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=None, close_fds=True, env=env)
    except (OSError, subprocess.SubprocessError) as exc:
        _error("supervisor: cannot start confined relay: %s" % exc, 1)
        return 0
    try:
        data, overflow = _read_bounded(process.stdout.fileno(), process)
    finally:
        try:
            process.stdout.close()
        except OSError:
            pass
    try:
        code = process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()
        _error("confined relay did not exit after closing protocol", 1)
        return 0
    if overflow:
        _error(overflow, 1)
        return 0
    if code != 0:
        _error("untrusted child exited with code %d" % code, 1)
        return 0
    payload, error = _parse_ipc(data)
    if error:
        _error(error, 1)
        return 0
    payload.pop("supervisor", None)
    _emit(payload, 1)
    return 0

def main(argv):
    if argv[1:2] == ["--pqr-confined-relay"]:
        return _main_confined_relay(argv)
    if len(argv) < 4:
        _error("supervisor: missing untrusted child command")
        return 0
    try:
        _become_non_dumpable()
    except (AttributeError, OSError) as exc:
        _error("supervisor: cannot become non-dumpable: %s" % exc)
        return 0
    try:
        os.set_inheritable(PROTOCOL_FD, False)
    except (AttributeError, OSError):
        pass
    read_fd, write_fd = os.pipe()
    if write_fd == PROTOCOL_FD:
        os.close(read_fd)
        os.close(write_fd)
        _error("supervisor: ipc descriptor collides with protocol descriptor")
        return 0
    env = dict(os.environ)
    env["PQR_IPC_FD"] = str(write_fd)
    try:
        process = subprocess.Popen(
            [argv[1]] + list(argv[2:]),
            stdin=subprocess.DEVNULL, stdout=2, stderr=None,
            close_fds=True, pass_fds=(write_fd,), env=env,
            preexec_fn=_install_child_filter)
    except (OSError, subprocess.SubprocessError) as exc:
        os.close(read_fd)
        os.close(write_fd)
        _error("supervisor: cannot start untrusted child: %s" % exc)
        return 0
    os.close(write_fd)
    try:
        data, overflow = _read_bounded(read_fd, process)
    finally:
        os.close(read_fd)
    try:
        code = process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()
        _error("untrusted child did not exit after closing ipc")
        return 0
    if overflow:
        _error(overflow)
        return 0
    if code != 0:
        _error("untrusted child exited with code %d" % code)
        return 0
    payload, error = _parse_ipc(data)
    if error:
        _error(error)
        return 0
    # "supervisor" is reserved for error envelopes the supervisor forms.
    payload.pop("supervisor", None)
    _emit(payload)
    return 0

if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
"""
_SUPERVISOR = _SUPERVISOR.replace("__PQR_SECCOMP_SOURCE__", _SECCOMP_SOURCE)


_LAUNCHER = """\
import ctypes, fcntl, json, os, platform, resource, selectors, subprocess, sys, threading

MAX_PAYLOAD = 1024 * 1024
PREFIX = "PQR_PROBE_PAYLOAD_V1:"
__PQR_SECCOMP_SOURCE__

def _limits():
    return (
        ("RLIMIT_CPU", int(os.environ.get("PQR_LIMIT_CPU", "5"))),
        ("RLIMIT_AS", int(os.environ.get("PQR_LIMIT_MEM", "512")) * 1024 * 1024),
        ("RLIMIT_FSIZE", int(os.environ.get("PQR_LIMIT_FILE", "8")) * 1024 * 1024),
        ("RLIMIT_NPROC", int(os.environ.get("PQR_LIMIT_NPROC", "64"))),
        ("RLIMIT_CORE", 0),
    )

def _apply_limits():
    for name, value in _limits():
        if not hasattr(resource, name):
            raise OSError("cannot apply %s limit %d: unsupported limit" % (name, value))
        limit = getattr(resource, name)
        try:
            resource.setrlimit(limit, (value, value))
        except (ValueError, OSError):
            try:
                soft, hard = resource.getrlimit(limit)
            except (ValueError, OSError):
                soft = hard = resource.RLIM_INFINITY
            if (soft == resource.RLIM_INFINITY or hard == resource.RLIM_INFINITY
                    or soft > value or hard > value):
                raise OSError("cannot apply %s limit %d" % (name, value))

def _parse(raw):
    if len(raw) > MAX_PAYLOAD:
        return None, "probe worker payload exceeds %d bytes" % MAX_PAYLOAD
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None, "probe worker payload is not valid UTF-8"
    if text.endswith("\\n"):
        text = text[:-1]
    if "\\n" in text or "\\r" in text:
        return None, "probe worker payload contains extra lines"
    if not text.startswith(PREFIX):
        return None, "probe worker payload has no frame prefix"
    try:
        value = json.loads(text[len(PREFIX):])
    except ValueError as exc:
        return None, "invalid probe worker payload: %s" % exc
    if not isinstance(value, dict):
        return None, "probe worker payload is not a JSON object"
    return text, ""

def _write_all(fd, data):
    view = memoryview(data)
    while view:
        written = os.write(fd, view)
        if written <= 0:
            return False
        view = view[written:]
    return True

def _fail(message, code=1):
    try:
        os.write(2, (message + "\\n").encode("utf-8", "replace"))
    except OSError:
        pass
    raise SystemExit(code)

def _harden():
    try:
        import ctypes
        if ctypes.CDLL(None, use_errno=True).prctl(4, 0, 0, 0, 0) != 0:
            raise OSError(ctypes.get_errno(), "PR_SET_DUMPABLE failed")
    except (OSError, AttributeError) as exc:
        _fail("cannot harden probe relay: %s" % exc)

def _single_threaded(stage):
    try:
        if threading.get_native_id() != os.getpid():
            return False
        with open("/proc/self/status", "r", encoding="ascii", errors="strict") as fh:
            for line in fh:
                if line.startswith("Threads:"):
                    return int(line.split()[1]) == 1
        return False
    except (OSError, ValueError):
        return False

def _exec_worker_notif(command):
    _apply_limits()
    if not command:
        _fail("exec mode requires a command", 2)
    try:
        os.dup2(0, 3)
    except OSError as exc:
        _fail("cannot confine probe worker: payload fd: %s" % exc)
    try:
        null = os.open(os.devnull, os.O_RDONLY)
        if null != 0:
            os.dup2(null, 0)
            os.close(null)
        os.dup2(2, 1)
    except OSError as exc:
        _fail("cannot confine probe worker: stdio setup: %s" % exc)
    raw_hs = os.environ.pop("PQR_HANDSHAKE_FD", "")
    try:
        hs = int(raw_hs)
    except (TypeError, ValueError):
        _fail("cannot confine probe worker: invalid handshake fd")
    if hs < 4 or hs >= 65536:
        _fail("cannot confine probe worker: invalid handshake fd: %d" % hs)
    try:
        if hs == 4:
            os.set_inheritable(4, False)
        else:
            os.dup2(hs, 4, inheritable=False)
            os.close(hs)
    except OSError as exc:
        _fail("cannot confine probe worker: handshake fd setup: %s" % exc)
    try:
        fd_flags = fcntl.fcntl(4, fcntl.F_GETFD)
    except OSError as exc:
        _fail("cannot confine probe worker: handshake fd check: %s" % exc)
    if not (fd_flags & fcntl.FD_CLOEXEC) or os.get_inheritable(4):
        _fail("cannot confine probe worker: handshake fd is not close-on-exec")
    try:
        os.closerange(5, 65536)
    except OSError:
        pass
    hs_sock = socket.socket(fileno=4)
    if not _single_threaded("pre-install"):
        _fail("confined exec: worker is not single-threaded at pre-install")
    try:
        listener_fd = install_process_filter_notif()
    except BaseException as exc:
        _fail("cannot confine probe worker: %s" % exc)
    if not _single_threaded("post-install"):
        try:
            os.close(listener_fd)
        except OSError:
            pass
        _fail("confined exec: worker is not single-threaded at post-install")
    try:
        sent = _send_listener_fd(hs_sock, listener_fd)
    except OSError:
        sent = False
    if not sent:
        try:
            os.close(listener_fd)
        except OSError:
            pass
        _fail("cannot transfer seccomp listener to relay")
    os.close(listener_fd)
    if not _recv_ready(hs_sock, HANDSHAKE_TIMEOUT):
        _fail("relay did not acknowledge seccomp listener")
    try:
        hs_sock.close()
    except OSError:
        pass
    resolved = os.environ.pop("PQR_RESOLVED_EXEC", "")
    raw_argv = os.environ.pop("PQR_EXEC_ARGV", "")
    try:
        exec_argv = json.loads(raw_argv)
    except (TypeError, ValueError):
        _fail("confined exec: invalid worker manifest")
    if (not isinstance(resolved, str) or not os.path.isabs(resolved)
            or "\\0" in resolved or not isinstance(exec_argv, list)
            or not all(isinstance(item, str) and "\\0" not in item for item in exec_argv)
            or exec_argv != list(command)):
        _fail("confined exec: invalid worker manifest")
    if not _single_threaded("pre-exec"):
        _fail("confined exec: worker is not single-threaded at pre-exec")
    try:
        real = os.path.realpath(resolved)
        xst = os.stat(real)
    except OSError as exc:
        _fail("confined exec: resolved executable changed: %s" % exc)
    if real != resolved:
        _fail("confined exec: resolved executable changed: symlink")
    if not stat.S_ISREG(xst.st_mode):
        _fail("confined exec: resolved executable changed: not a regular file")
    if not os.access(real, os.X_OK):
        _fail("confined exec: resolved executable changed: not executable")
    try:
        os.execv(resolved, list(exec_argv))
    except OSError as exc:
        _fail("cannot start probe worker: %s" % exc)

def _exec_worker(command, confine=False):
    if confine:
        _exec_worker_notif(command)
        return
    _apply_limits()
    os.dup2(0, 3)
    try:
        null = os.open(os.devnull, os.O_RDONLY)
        if null != 0:
            os.dup2(null, 0)
            os.close(null)
    except OSError:
        pass
    os.dup2(2, 1)
    if not command:
        _fail("exec mode requires a command", 2)
    try:
        os.closerange(4, 65536)
    except OSError:
        pass
    try:
        os.execvp(command[0], command)
    except OSError as exc:
        _fail("cannot start probe worker: %s" % exc)

_SHELL_WRAPPERS = {"sh", "bash", "dash", "zsh", "ksh", "mksh", "ash", "busybox", "env"}
_DENIED_EXEC_ROOTS = ("/tmp", "/proc", "/dev")
_MANIFEST_KEYS = {"v", "workdir", "path", "ro_roots"}

def _inside(path, root):
    root = root.rstrip("/") or "/"
    if root == "/":
        return path.startswith("/")
    return path == root or path.startswith(root + "/")

def _resolve_fail(message):
    _fail(message, 126)

def _manifest_pairs(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("duplicate key: %s" % key)
        out[key] = value
    return out

def _load_manifest():
    raw = os.environ.pop("PQR_CONFINED_RESOLVE", None)
    if raw is None:
        _resolve_fail("confined exec: invalid resolution manifest: missing")
    try:
        obj = json.loads(raw, object_pairs_hook=_manifest_pairs)
    except ValueError as exc:
        _resolve_fail("confined exec: invalid resolution manifest: %s" % exc)
    return _validate_manifest(obj)

def _validate_manifest(obj):
    def bad(reason):
        _resolve_fail("confined exec: invalid resolution manifest: %s" % reason)
    if not isinstance(obj, dict) or set(obj.keys()) != _MANIFEST_KEYS:
        bad("keys")
    if type(obj["v"]) is not int or obj["v"] != 1:
        bad("version")
    def abs_string(value, label):
        if (not isinstance(value, str) or not value or "\\0" in value
                or not os.path.isabs(value)):
            bad(label)
        return value
    workdir = abs_string(obj["workdir"], "workdir")
    if os.path.realpath(os.getcwd()) != workdir or os.path.realpath(workdir) != workdir:
        bad("workdir mismatch")
    roots_raw = obj["ro_roots"]
    if not isinstance(roots_raw, list) or not roots_raw:
        bad("ro_roots")
    ro_roots = []
    for item in roots_raw:
        root = abs_string(item, "ro_roots")
        if root == "/" or os.path.normpath(root) != root:
            bad("ro_roots entry: %s" % root)
        ro_roots.append(root)
    path_raw = obj["path"]
    if not isinstance(path_raw, list) or not path_raw:
        bad("path")
    path = []
    for item in path_raw:
        entry = abs_string(item, "path")
        if os.path.normpath(entry) != entry or os.path.realpath(entry) != entry:
            bad("path entry not canonical: %s" % entry)
        if entry == workdir or _inside(entry, workdir):
            bad("path entry in workdir: %s" % entry)
        if any(entry == d or _inside(entry, d) for d in _DENIED_EXEC_ROOTS):
            bad("path entry in denied mount: %s" % entry)
        if not any(_inside(entry, root) for root in ro_roots):
            bad("path entry outside ro_roots: %s" % entry)
        path.append(entry)
    return {"workdir": workdir, "path": path, "ro_roots": ro_roots}

def _check_regular_executable(real, roots, workdir, allow_workdir):
    in_workdir = _inside(real, workdir)
    if in_workdir:
        if not allow_workdir:
            _resolve_fail("confined exec: path is in the workdir: %s" % real)
    elif not any(_inside(real, root) for root in roots):
        _resolve_fail("confined exec: path is outside allowed roots: %s" % real)
    try:
        st = os.stat(real)
    except OSError:
        _resolve_fail("confined exec: executable not found: %s" % real)
    if not stat.S_ISREG(st.st_mode):
        _resolve_fail("confined exec: not a regular file: %s" % real)
    if not os.access(real, os.X_OK):
        _resolve_fail("confined exec: not executable: %s" % real)

def _check_wrapper_and_shebang(real, roots, workdir):
    if os.path.basename(real) in _SHELL_WRAPPERS:
        _resolve_fail("confined exec: shell or wrapper executable is not allowed: %s" % real)
    try:
        with open(real, "rb") as fh:
            head = fh.read(256)
    except OSError:
        _resolve_fail("confined exec: cannot read executable: %s" % real)
    if not head.startswith(b"#!"):
        return
    line = head[2:].split(b"\\n", 1)[0].rstrip(b"\\r")
    parts = line.split()
    if not parts:
        _resolve_fail("confined exec: empty shebang in %s" % real)
    try:
        interp = parts[0].decode("utf-8")
    except UnicodeDecodeError:
        _resolve_fail("confined exec: non-UTF-8 shebang interpreter in %s" % real)
    if not os.path.isabs(interp):
        _resolve_fail("confined exec: non-absolute shebang interpreter in %s" % real)
    interp_real = os.path.realpath(interp)
    if (not any(_inside(interp_real, root) for root in roots)
            or _inside(interp_real, workdir)
            or any(interp_real == d or _inside(interp_real, d)
                   for d in _DENIED_EXEC_ROOTS)):
        _resolve_fail("confined exec: shebang interpreter outside allowed roots: %s" % interp)
    if os.path.basename(interp_real) in _SHELL_WRAPPERS:
        _resolve_fail("confined exec: unsafe shebang interpreter: %s" % interp)
    try:
        ist = os.stat(interp_real)
    except OSError:
        _resolve_fail("confined exec: shebang interpreter not found: %s" % interp)
    if not stat.S_ISREG(ist.st_mode) or not os.access(interp_real, os.X_OK):
        _resolve_fail("confined exec: shebang interpreter not executable: %s" % interp)

def _resolve_exec(manifest, argv):
    if not argv or not isinstance(argv[0], str) or not argv[0] or "\\0" in argv[0]:
        _resolve_fail("confined exec: empty argv[0]")
    arg0 = argv[0]
    workdir = manifest["workdir"]
    roots = manifest["ro_roots"]
    if os.path.isabs(arg0):
        if (not _inside(arg0, workdir)
                and any(arg0 == d or _inside(arg0, d) for d in _DENIED_EXEC_ROOTS)):
            _resolve_fail("confined exec: path is in a denied mount: %s" % arg0)
        real = os.path.realpath(arg0)
        if (not _inside(real, workdir)
                and any(real == d or _inside(real, d) for d in _DENIED_EXEC_ROOTS)):
            _resolve_fail("confined exec: path is in a denied mount: %s" % arg0)
        _check_regular_executable(real, roots, workdir, True)
        _check_wrapper_and_shebang(real, roots, workdir)
        return real
    if "/" in arg0:
        real = os.path.realpath(os.path.join(workdir, arg0))
        if not _inside(real, workdir):
            _resolve_fail("confined exec: relative path escapes workdir: %s" % arg0)
        _check_regular_executable(real, roots, workdir, True)
        _check_wrapper_and_shebang(real, roots, workdir)
        return real
    for entry in manifest["path"]:
        candidate = os.path.join(entry, arg0)
        real = os.path.realpath(candidate)
        if not any(_inside(real, root) for root in roots):
            continue
        if _inside(real, workdir) or any(real == d or _inside(real, d) for d in _DENIED_EXEC_ROOTS):
            continue
        try:
            st = os.stat(real)
        except OSError:
            continue
        if not stat.S_ISREG(st.st_mode) or not os.access(real, os.X_OK):
            continue
        _check_wrapper_and_shebang(real, roots, workdir)
        return real
    _resolve_fail("confined exec: executable not found on trusted path: %s" % arg0)

def _relay_notif(argv):
    _harden()
    manifest = _load_manifest()
    resolved = _resolve_exec(manifest, argv)
    read_fd, write_fd = os.pipe()
    try:
        relay_sock, worker_sock = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    except OSError as exc:
        os.close(read_fd)
        os.close(write_fd)
        _fail("cannot create handshake socket: %s" % exc)
    try:
        relay_sock.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
    except OSError as exc:
        relay_sock.close()
        worker_sock.close()
        os.close(read_fd)
        os.close(write_fd)
        _fail("cannot set handshake credentials: %s" % exc)
    helper = os.path.abspath(__file__)
    child = [sys.executable, "-s", "-B", helper, "--pqr-exec", "--pqr-confine"]
    child.extend(argv)
    env = dict(os.environ)
    env["PQR_HANDSHAKE_FD"] = str(worker_sock.fileno())
    env["PQR_RESOLVED_EXEC"] = resolved
    env["PQR_EXEC_ARGV"] = json.dumps(list(argv))
    try:
        process = subprocess.Popen(
            child, stdin=write_fd, stdout=None, stderr=None, env=env,
            close_fds=True, pass_fds=(write_fd, worker_sock.fileno()))
    except OSError as exc:
        relay_sock.close()
        worker_sock.close()
        os.close(read_fd)
        os.close(write_fd)
        _fail("cannot start probe worker: %s" % exc)
    os.close(write_fd)
    worker_sock.close()
    data = bytearray()
    oversized = False
    last_error = ""
    listener_fd = None
    selector = None
    state = STATE_INITIAL_EXEC_PENDING
    try:
        machine = platform.machine()
        try:
            relay_sock.settimeout(HANDSHAKE_TIMEOUT)
            listener_fd = _recv_listener_fd(relay_sock, process.pid)
            if not _send_ready(relay_sock):
                raise _HandshakeError("cannot send READY to worker")
        except _HandshakeError as exc:
            last_error = "cannot establish seccomp listener: %s" % exc
        finally:
            try:
                relay_sock.close()
            except OSError:
                pass
        if not last_error:
            os.set_blocking(read_fd, False)
            os.set_blocking(listener_fd, False)
            selector = selectors.DefaultSelector()
            selector.register(read_fd, selectors.EVENT_READ)
            selector.register(listener_fd, selectors.EVENT_READ)
            eof = False
            while True:
                events = selector.select(0.2)
                if events:
                    for key, _mask in events:
                        if key.fd == read_fd:
                            try:
                                chunk = os.read(read_fd, 65536)
                            except BlockingIOError:
                                continue
                            if not chunk:
                                eof = True
                                try:
                                    selector.unregister(read_fd)
                                except (KeyError, ValueError):
                                    pass
                                continue
                            data.extend(chunk)
                            if len(data) > MAX_PAYLOAD + 1:
                                oversized = True
                                break
                        else:
                            try:
                                raw = _notif_recv(listener_fd)
                                if raw is None:
                                    if state != STATE_DENY_ALL:
                                        state = STATE_ABORTED
                                        last_error = "lost notification before confirmed CONTINUE"
                                else:
                                    req = _parse_notif(raw)
                                    state, err = _handle_notification(
                                        state, req, listener_fd, process.pid, machine)
                                    if state == STATE_ABORTED:
                                        last_error = err or "notification protocol aborted"
                            except _NotifAbort as exc:
                                last_error = str(exc)
                                state = STATE_ABORTED
                            if last_error:
                                break
                    if oversized or last_error:
                        break
                if process.poll() is not None:
                    while True:
                        try:
                            chunk = os.read(read_fd, 65536)
                        except BlockingIOError:
                            chunk = b""
                        if not chunk:
                            eof = True
                            break
                        data.extend(chunk)
                        if len(data) > MAX_PAYLOAD + 1:
                            oversized = True
                            break
                    if oversized or last_error:
                        break
                    if state != STATE_DENY_ALL:
                        last_error = ("worker exited before a confirmed CONTINUE (state %s)"
                                      % state)
                        state = STATE_ABORTED
                        break
                    if eof:
                        break
        if not last_error and not oversized and state != STATE_DENY_ALL:
            last_error = "relay exited before a confirmed CONTINUE (state %s)" % state
            state = STATE_ABORTED
    finally:
        if selector is not None:
            try:
                selector.close()
            except OSError:
                pass
        for fd in (listener_fd, read_fd):
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
        for sock in (relay_sock, worker_sock):
            try:
                sock.close()
            except OSError:
                pass
        if process.poll() is None:
            try:
                process.terminate()
            except OSError:
                pass
            try:
                process.wait(timeout=2)
            except Exception:
                try:
                    process.kill()
                except OSError:
                    pass
                try:
                    process.wait(timeout=2)
                except Exception:
                    pass
    if last_error:
        _fail("confined exec: %s" % last_error)
    code = process.wait()
    if oversized:
        _fail("probe worker payload exceeds %d bytes" % MAX_PAYLOAD)
    if code != 0:
        raise SystemExit(128 - code if code < 0 else code)
    text, error = _parse(bytes(data))
    if error:
        _fail(error)
    if not _write_all(1, (text + "\\n").encode("utf-8")):
        _fail("protocol channel is closed")
    raise SystemExit(0)

def _relay(argv, confine=False):
    if confine:
        return _relay_notif(argv)
    _harden()
    read_fd, write_fd = os.pipe()
    helper = os.path.abspath(__file__)
    child = [sys.executable, "-s", "-B", helper, "--pqr-exec"]
    child.extend(argv)
    try:
        process = subprocess.Popen(
            child,
            stdin=write_fd, stdout=None, stderr=None,
            close_fds=True, pass_fds=(write_fd,))
    except OSError as exc:
        os.close(read_fd)
        os.close(write_fd)
        _fail("cannot start probe worker: %s" % exc)
    os.close(write_fd)
    data = bytearray()
    selector = selectors.DefaultSelector()
    os.set_blocking(read_fd, False)
    selector.register(read_fd, selectors.EVENT_READ)
    oversized = False
    try:
        while True:
            ready = selector.select(0.2)
            if ready:
                try:
                    chunk = os.read(read_fd, 65536)
                except BlockingIOError:
                    continue
                if not chunk:
                    break
                data.extend(chunk)
                if len(data) > MAX_PAYLOAD + 1:
                    oversized = True
                    process.kill()
                    break
            elif process.poll() is not None:
                try:
                    chunk = os.read(read_fd, 65536)
                except BlockingIOError:
                    chunk = b""
                if not chunk:
                    break
                data.extend(chunk)
    finally:
        selector.close()
        os.close(read_fd)
    code = process.wait()
    if oversized:
        _fail("probe worker payload exceeds %d bytes" % MAX_PAYLOAD)
    if code != 0:
        raise SystemExit(128 - code if code < 0 else code)
    text, error = _parse(bytes(data))
    if error:
        _fail(error)
    if not _write_all(1, (text + "\\n").encode("utf-8")):
        _fail("protocol channel is closed")
    raise SystemExit(0)

if __name__ == "__main__":
    if sys.argv[1:2] == ["--pqr-relay"]:
        args = sys.argv[2:]
        confine = bool(args) and args[0] == "--pqr-confine"
        if confine:
            args = args[1:]
        if not args:
            _fail("relay mode requires a command", 2)
        _relay(args, confine)
    elif sys.argv[1:2] == ["--pqr-exec"]:
        args = sys.argv[2:]
        confine = bool(args) and args[0] == "--pqr-confine"
        if confine:
            args = args[1:]
        _exec_worker(args, confine)
    else:
        _apply_limits()
        os.execvp(sys.argv[1], sys.argv[1:])
"""
_LAUNCHER = _LAUNCHER.replace("__PQR_SECCOMP_SOURCE__", _SECCOMP_SOURCE)

_PROGRAM_BINDS = ("/usr/local", "/opt", "/usr/include")
_PROGRAM_PATH_FALLBACKS = ("/usr/local/bin", "/usr/bin", "/bin")
_PROGRAM_NAMES = ("go", "javac", "java", "rustc", "cargo", "node",
                  "csc", "mcs", "mono-csc", "mono", "tsc", "kotlinc")
_PROGRAM_DENIED = ("/tmp", "/proc", "/dev")


def _program_binds() -> list[Path]:
    return [Path(name) for name in _PROGRAM_BINDS
            if Path(name).exists() and Path(name) not in _RUNTIME_BINDS]


def _program_roots() -> list[Path]:
    """Host paths bound read-only into the sandbox where a toolchain may live."""
    roots: list[Path] = []
    for src in list(_runspace_binds()) + _program_binds():
        if src.exists() and src not in roots:
            roots.append(src)
    return roots


def _inside_program_root(path: str, roots: list[Path]) -> bool:
    return any(path == str(root) or path.startswith(str(root).rstrip("/") + "/")
               for root in roots)


def _sandbox_program_dir(entry: str, roots: list[Path]) -> bool:
    """True for a canonical directory that is read-only inside the sandbox."""
    if not entry or "\x00" in entry or not os.path.isabs(entry):
        return False
    if os.path.normpath(entry) != entry or os.path.realpath(entry) != entry:
        return False
    if not os.path.isdir(entry):
        return False
    if any(entry == d or entry.startswith(d + "/") for d in _PROGRAM_DENIED):
        return False
    return _inside_program_root(entry, roots)


def _sandbox_executable(path: str, roots: list[Path]) -> bool:
    """True when the binary and its symlink target live in sandbox-bound dirs."""
    if not path or "\x00" in path:
        return False
    absolute = os.path.abspath(path)
    directory = os.path.dirname(absolute)
    resolved = os.path.dirname(os.path.realpath(absolute))
    return (_inside_program_root(directory, roots)
            and _sandbox_program_dir(os.path.realpath(directory), roots)
            and _sandbox_program_dir(resolved, roots))


def _allowed_program_dirs(roots: list[Path]) -> list[str]:
    entries: list[str] = []
    for raw in list(os.environ.get("PATH", "").split(":")) + list(_PROGRAM_PATH_FALLBACKS):
        if not raw or "\x00" in raw or not os.path.isabs(raw):
            continue
        canonical = os.path.realpath(raw)
        if _sandbox_program_dir(canonical, roots) and canonical not in entries:
            entries.append(canonical)
    return entries


def sandbox_which(name: str, roots: list[Path] | None = None) -> str | None:
    """Resolve a toolchain binary only to a file the sandbox can execute.

    ``shutil.which`` returns the first host PATH hit, which may be a directory
    that is not bound into the sandbox (for example ``~/.cargo/bin``).  Such a
    hit is rejected and the sandbox-visible directories are searched instead.
    """
    if not name or "\x00" in name:
        return None
    if roots is None:
        roots = _program_roots()
    found = shutil.which(name)
    if not found:
        return None
    if _sandbox_executable(found, roots):
        return found
    for directory in _allowed_program_dirs(roots):
        candidate = os.path.join(directory, name)
        if (os.path.isfile(candidate) and os.access(candidate, os.X_OK)
                and _sandbox_executable(candidate, roots)):
            return candidate
    return None


def _confined_path(workdir: Path) -> list[str]:
    roots = _program_roots()
    entries: list[str] = []
    work_text = str(workdir)
    for entry in _program_path().split(":"):
        if not _sandbox_program_dir(entry, roots):
            continue
        if entry == work_text or work_text.startswith(entry.rstrip("/") + "/"):
            continue
        if entry not in entries:
            entries.append(entry)
    if not entries:
        entries = [os.path.realpath("/usr/bin")]
    return entries


def _program_path() -> str:
    roots = _program_roots()
    entries = _allowed_program_dirs(roots)
    for name in _PROGRAM_NAMES:
        found = sandbox_which(name, roots)
        if not found:
            continue
        directory = os.path.realpath(os.path.dirname(found))
        if _sandbox_program_dir(directory, roots) and directory not in entries:
            entries.append(directory)
    return ":".join(entries)


def _program_env(workdir: Path) -> dict[str, str]:
    roots = _program_roots()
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
    go = sandbox_which("go", roots)
    if go:
        root = Path(go).resolve().parent.parent
        if (root / "bin" / "go").exists() and _sandbox_program_dir(str(root), roots):
            env["GOROOT"] = str(root)
    javac = sandbox_which("javac", roots)
    if javac:
        home = Path(javac).resolve().parent.parent
        if (home / "bin").is_dir() and _sandbox_program_dir(str(home), roots):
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
    because the caller's limits describe the probe run, not compilation.  The
    run step uses ``limits.memory_mb`` as its base and the build step uses
    ``max(limits.memory_mb, MIN_BUILD_MEMORY_MB)``; a command ``memory_mb``
    may raise that base up to ``MAX_COMMAND_MEMORY_MB``.  Values above the
    ceiling are rejected by :func:`pqreadiness.verification.engine.program_probe`
    and clamped here for direct callers.  ``probe_sha256`` covers the
    declared files and commands, so a provenance record names the exact
    generated source that ran.

    Build boundary: the trusted launcher is read from the read-only trusted
    mount (TRUSTED_MOUNT), never from the writable workdir.  A build command
    runs the compiler in bwrap with the writable workdir and the read-only
    trusted mount, but without the seccomp USER_NOTIF confinement: compilers
    and linkers need fork/exec.  Build outputs in the workdir are untrusted
    inputs to the separate, confined run phase; the program-run isolation
    guarantees below do not extend to the build phase.  The run phase invokes
    the trusted relay (RELAY_FLAG, CONFINE_FLAG), which resolves the target
    executable from the confinement manifest, grants exactly one CONTINUE for
    the initial execve and denies every later execve.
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
    for command in declared_commands:
        if "memory_mb" in command:
            requested = command["memory_mb"]
            if (isinstance(requested, bool) or not isinstance(requested, int)
                    or requested <= 0):
                return Run(limits=limits, probe_sha256=probe_hash,
                           isolated=False, sandbox="",
                           error="invalid command memory_mb",
                           run_id=secrets.token_hex(16), started_at=started_at)
    binary = shutil.which(SANDBOX)
    if not binary or not available():
        return Run(
            limits=limits, probe_sha256=probe_hash, isolated=False, sandbox="",
            unsupported=_UNAVAILABLE, run_id=secrets.token_hex(16),
            started_at=started_at,
        )
    workdir = Path(tempfile.mkdtemp(prefix="pqreadiness-prog-")).resolve()
    trusted: Path | None = None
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
        trusted = Path(tempfile.mkdtemp(prefix="pqreadiness-trusted-")).resolve()
        (trusted / "_pqr_launch.py").write_text(_LAUNCHER, encoding="utf-8")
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
                base_mem = max(limits.memory_mb, MIN_BUILD_MEMORY_MB)
                nproc = 1024
            else:
                if run_started is None:
                    run_started = time.monotonic()
                timeout = limits.timeout
                cpu = limits.cpu_seconds
                base_mem = limits.memory_mb
                nproc = 128
            mem = base_mem
            if "memory_mb" in command:
                mem = max(base_mem, min(command["memory_mb"],
                                        MAX_COMMAND_MEMORY_MB))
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
            if phase != "build":
                step_env["PQR_CONFINED_RESOLVE"] = json.dumps(
                    _confined_manifest(workdir, binds, root), sort_keys=True)
            sandbox = [
                binary, "--die-with-parent", "--new-session", "--clearenv",
                "--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp",
                "--dir", "/run", "--dir", TRUSTED_MOUNT,
            ]
            for src in binds:
                if src.exists():
                    sandbox.extend(["--ro-bind", str(src), str(src)])
            if root != Path("/") and workdir not in root.parents and root != workdir:
                sandbox.extend(["--ro-bind", str(root), str(root)])
            sandbox.extend(["--ro-bind", str(trusted), TRUSTED_MOUNT])
            sandbox.extend([
                "--bind", str(workdir), str(workdir),
                "--chdir", str(workdir),
                *SANDBOX_IDENTITY_OPTIONS,
                "--unshare-net", "--unshare-pid", "--unshare-ipc", "--unshare-uts",
            ])
            for key, value in step_env.items():
                sandbox.extend(["--setenv", key, value])
            launcher = [TRUSTED_LAUNCHER]
            if phase != "build":
                launcher.append(RELAY_FLAG)
                launcher.append(CONFINE_FLAG)
            sandbox.extend(["--", _runtime_python(), "-s", "-B",
                            *launcher, *argv])
            limit = MAX_BUILD_OUTPUT_BYTES if phase == "build" else MAX_STDOUT_BYTES
            exit_code, out, err, step_timed_out, step_oversized = _collect_process(
                sandbox, cwd=str(workdir), timeout=remaining, max_stdout=limit)
            timed_out = timed_out or step_timed_out
            stderr += err
            if phase == "build":
                stdout = (stdout + out)[-(MAX_STDOUT_BYTES + 4000):]
            else:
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
                if payload is not None and _supervisor_failure(payload):
                    detail = str(payload.get("detail") or "supervisor error")
                    finished.error = (detail if detail.startswith("no result")
                                      else "no result: " + detail)
                elif payload is not None:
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
        if trusted is not None:
            shutil.rmtree(trusted, ignore_errors=True)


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
