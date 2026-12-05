"""Kernel-level confinement for sandboxed commands on Linux and macOS (every program, not only Python).

* **Linux: Landlock.** An unprivileged kernel LSM (Linux 5.13+), no root needed. The command and all its children
  may write only inside the jail's own folders. With Landlock ABI 4+ (Linux 6.7+), outgoing TCP connections are
  refused too when the sandbox has no network. Applied in the child just before ``exec``, with
  ``PR_SET_NO_NEW_PRIVS``, so no program started inside can lift it.
* **macOS: ``sandbox-exec``.** The built-in Seatbelt sandbox, with a profile that denies writes outside the
  jail's folders and outgoing network (except loopback) when the sandbox has no network.

Both fail closed: if the kernel supports the mechanism but applying it fails, the command does not run. Where
the mechanism is unavailable (an older kernel, Landlock disabled), the sandbox says so in
``SandboxResult.isolation`` instead of claiming protection it doesn't have.
"""

from __future__ import annotations

import ctypes
import os
import platform
import shutil
import subprocess
import sys
from pathlib import Path

# ----------------------------------------------------------------------------------------------- Landlock
_NR = {"x86_64": (444, 445, 446), "aarch64": (444, 445, 446), "arm64": (444, 445, 446)}
_CREATE_RULESET_VERSION = 1
_RULE_PATH_BENEATH = 1
_PR_SET_NO_NEW_PRIVS = 38
_FS = {"write_file": 1 << 1, "remove_dir": 1 << 4, "remove_file": 1 << 5, "make_char": 1 << 6, "make_dir": 1 << 7,
       "make_reg": 1 << 8, "make_sock": 1 << 9, "make_fifo": 1 << 10, "make_block": 1 << 11, "make_sym": 1 << 12,
       "refer": 1 << 13, "truncate": 1 << 14}
_NET_CONNECT_TCP = 1 << 1


class _RulesetAttr(ctypes.Structure):
    _fields_ = [("handled_access_fs", ctypes.c_uint64), ("handled_access_net", ctypes.c_uint64)]


class _PathBeneath(ctypes.Structure):
    _pack_ = 1
    _fields_ = [("allowed_access", ctypes.c_uint64), ("parent_fd", ctypes.c_int32)]


def _libc():
    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long
    return libc


def landlock_abi() -> int:
    """The kernel's Landlock ABI version, or 0 when Landlock is unavailable."""
    nr = _NR.get(platform.machine())
    if not sys.platform.startswith("linux") or nr is None:
        return 0
    try:
        v = _libc().syscall(ctypes.c_long(nr[0]), None, ctypes.c_size_t(0), ctypes.c_uint32(_CREATE_RULESET_VERSION))
    except (OSError, AttributeError):
        return 0
    return int(v) if v > 0 else 0


def _write_access(abi: int) -> int:
    acc = 0
    for name, bit in _FS.items():
        if (name == "refer" and abi < 2) or (name == "truncate" and abi < 3):
            continue
        acc |= bit
    return acc


def landlock_restrict(writable: list[str], deny_network: bool, abi: int) -> None:
    """Called in the child (pre-exec): writes allowed only beneath ``writable`` (and /dev); optionally no TCP."""
    libc = _libc()
    create, add_rule, restrict_self = _NR[platform.machine()]
    access = _write_access(abi)
    net = _NET_CONNECT_TCP if deny_network and abi >= 4 else 0
    attr = _RulesetAttr(access, net)
    size = ctypes.sizeof(_RulesetAttr) if abi >= 4 else 8
    fd = libc.syscall(ctypes.c_long(create), ctypes.byref(attr), ctypes.c_size_t(size), ctypes.c_uint32(0))
    if fd < 0:
        raise OSError(ctypes.get_errno(), "landlock_create_ruleset failed")
    try:
        for d in [*writable, "/dev"]:
            try:
                pfd = os.open(d, os.O_PATH | os.O_CLOEXEC)
            except OSError:
                continue
            try:
                rule = _PathBeneath(access, pfd)
                if libc.syscall(ctypes.c_long(add_rule), ctypes.c_int(fd), ctypes.c_int(_RULE_PATH_BENEATH),
                                ctypes.byref(rule), ctypes.c_uint32(0)) < 0:
                    raise OSError(ctypes.get_errno(), f"landlock_add_rule failed for {d}")
            finally:
                os.close(pfd)
        if libc.prctl(_PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
            raise OSError(ctypes.get_errno(), "prctl(NO_NEW_PRIVS) failed")
        if libc.syscall(ctypes.c_long(restrict_self), ctypes.c_int(fd), ctypes.c_uint32(0)) < 0:
            raise OSError(ctypes.get_errno(), "landlock_restrict_self failed")
    finally:
        os.close(fd)


# ----------------------------------------------------------------------------------------------- macOS
def seatbelt_available() -> bool:
    if sys.platform != "darwin" or not shutil.which("sandbox-exec"):
        return False
    try:
        r = subprocess.run(["sandbox-exec", "-p", "(version 1)(allow default)", "/usr/bin/true"],
                           capture_output=True, timeout=10, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return r.returncode == 0


def _sb(s: str) -> str:
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


def seatbelt_profile(writable: list[str], deny_network: bool) -> str:
    allows = " ".join(f"(subpath {_sb(os.path.realpath(d))})" for d in writable)
    lines = ["(version 1)", "(allow default)", "(deny file-write*)",
             f"(allow file-write* {allows} (literal \"/dev/null\") (literal \"/dev/zero\") "
             "(regex #\"^/dev/fd/\") (regex #\"^/dev/tty\") (literal \"/dev/dtracehelper\"))"]
    if deny_network:
        lines += ["(deny network-outbound (remote ip))", "(allow network-outbound (remote ip \"localhost:*\"))"]
    return "".join(lines)


def describe(writable: list[Path], deny_network: bool) -> tuple[str, list[str]]:
    """Which kernel mechanism applies here: ("landlock"|"seatbelt"|"none", isolation notes)."""
    if sys.platform.startswith("linux"):
        abi = landlock_abi()
        if abi:
            notes = [f"landlock (kernel, ABI {abi}): writes only inside the jail, for every program"]
            if deny_network:
                notes.append("landlock: outgoing TCP refused" if abi >= 4 else
                             "landlock: network not restricted (kernel ABI < 4)")
            return "landlock", notes
        return "none", ["kernel confinement unavailable (Landlock not enabled in this kernel)"]
    if sys.platform == "darwin":
        if seatbelt_available():
            notes = ["sandbox-exec (kernel Seatbelt): writes only inside the jail, for every program"]
            if deny_network:
                notes.append("sandbox-exec: outgoing network refused (loopback allowed)")
            return "seatbelt", notes
        return "none", ["kernel confinement unavailable (sandbox-exec missing)"]
    return "none", []
