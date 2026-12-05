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
_READ = (1 << 2) | (1 << 3)                        # read_file, read_dir
_FILE_ONLY = (1 << 0) | (1 << 1) | (1 << 2) | (1 << 14)   # rights valid on a file (execute, write, read, truncate)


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


def read_allowlist(deny: list[str], keep: list[str]) -> list[str]:
    """Paths that may be read: everything except the ``deny`` folders (the user's home), plus ``keep`` paths that
    lie inside them (the Python installation). Computed in the parent, before the child starts."""
    denied = [os.path.realpath(d) for d in deny if d and os.path.isdir(d)]
    out: list[str] = []

    def inside(p: str, root: str) -> bool:
        return p == root or p.startswith(root.rstrip("/") + "/")

    def walk(root: str) -> None:
        try:
            entries = os.listdir(root)
        except OSError:
            return
        for e in entries:
            rp = os.path.realpath(os.path.join(root, e))
            if any(inside(rp, d) for d in denied):
                continue                                   # the home folder itself, or a link into it
            if any(inside(d, rp) for d in denied):
                walk(rp)                                   # a denied folder lies below: allow its siblings only
            else:
                out.append(rp)

    walk("/")
    out += [os.path.realpath(k) for k in keep if k and os.path.exists(k)]
    return list(dict.fromkeys(out))


def landlock_restrict(writable: list[str], deny_network: bool, abi: int,
                      readable: list[str] | None = None) -> None:
    """Called in the child (pre-exec): writes allowed only beneath ``writable`` (and /dev); optionally no TCP;
    with ``readable``, files can be read only beneath those paths (the user's home is left out)."""
    libc = _libc()
    create, add_rule, restrict_self = _NR[platform.machine()]
    access = _write_access(abi)
    read = _READ if readable is not None else 0
    net = _NET_CONNECT_TCP if deny_network and abi >= 4 else 0
    attr = _RulesetAttr(access | read, net)
    size = ctypes.sizeof(_RulesetAttr) if abi >= 4 else 8
    fd = libc.syscall(ctypes.c_long(create), ctypes.byref(attr), ctypes.c_size_t(size), ctypes.c_uint32(0))
    if fd < 0:
        raise OSError(ctypes.get_errno(), "landlock_create_ruleset failed")
    try:
        rules = [(d, access | read) for d in [*writable, "/dev"]] + [(d, read) for d in (readable or [])]
        for d, allowed in rules:
            try:
                pfd = os.open(d, os.O_PATH | os.O_CLOEXEC)
            except OSError:
                continue
            try:
                if not os.path.isdir(d):
                    allowed &= _FILE_ONLY
                if not allowed:
                    continue
                rule = _PathBeneath(allowed, pfd)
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


def seatbelt_profile(writable: list[str], deny_network: bool, deny_read: list[str] | None = None,
                     keep_read: list[str] | None = None) -> str:
    allows = " ".join(f"(subpath {_sb(os.path.realpath(d))})" for d in writable)
    lines = ["(version 1)", "(allow default)", "(deny file-write*)",
             f"(allow file-write* {allows} (literal \"/dev/null\") (literal \"/dev/zero\") "
             "(regex #\"^/dev/fd/\") (regex #\"^/dev/tty\") (literal \"/dev/dtracehelper\"))"]
    denied = [d for d in (deny_read or []) if d and os.path.isdir(d)]
    if denied:
        # file contents in the user's home can't be read (later rules win, so the jail and Python stay readable)
        lines.append("(deny file-read-data " + " ".join(f"(subpath {_sb(os.path.realpath(d))})" for d in denied) + ")")
        keep = [*writable, *(k for k in (keep_read or []) if k and os.path.exists(k))]
        lines.append("(allow file-read-data " + " ".join(f"(subpath {_sb(os.path.realpath(k))})" for k in keep) + ")")
    if deny_network:
        lines += ["(deny network-outbound (remote ip))", "(allow network-outbound (remote ip \"localhost:*\"))"]
    return "".join(lines)


def python_paths() -> list[str]:
    """Where the running Python lives: it must stay readable even if it is installed in the home folder."""
    return list(dict.fromkeys(p for p in (sys.prefix, sys.base_prefix, sys.exec_prefix,
                                          os.path.dirname(os.path.realpath(sys.executable))) if p))


def describe(writable: list[Path], deny_network: bool) -> tuple[str, list[str]]:
    """Which kernel mechanism applies here: ("landlock"|"seatbelt"|"none", isolation notes)."""
    if sys.platform.startswith("linux"):
        abi = landlock_abi()
        if abi:
            notes = [f"landlock (kernel, ABI {abi}): writes only inside the jail, for every program",
                     "landlock: files in the user's home folder can't be read"]
            if deny_network:
                notes.append("landlock: outgoing TCP refused" if abi >= 4 else
                             "landlock: network not restricted (kernel ABI < 4)")
            return "landlock", notes
        return "none", ["kernel confinement unavailable (Landlock not enabled in this kernel)"]
    if sys.platform == "darwin":
        if seatbelt_available():
            notes = ["sandbox-exec (kernel Seatbelt): writes only inside the jail, for every program",
                     "sandbox-exec: file contents in the user's home folder can't be read"]
            if deny_network:
                notes.append("sandbox-exec: outgoing network refused (loopback allowed)")
            return "seatbelt", notes
        return "none", ["kernel confinement unavailable (sandbox-exec missing)"]
    return "none", []
