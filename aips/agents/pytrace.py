"""Runtime tracing for Python scripts that run in the sandbox (PEP 578 audit hooks).

Static analysis reads what a script *says*; some behaviour is only decided while it runs (a function looked up
by a computed name, a module imported by a built string). When the sandbox runs ``python script.py`` or
``python -c ...``, AIPS starts the interpreter with a small bootstrap that installs an audit hook *before* the
script's first line. Every sensitive operation raises an audit event that the hook sees and can refuse:

* writing, deleting, renaming or chmod-ing anything outside the jail;
* reading credential files (``.env``, SSH keys, cloud credentials ...);
* any network connection that is not loopback (unless the sandbox allows network);
* starting a process whose command matches a destructive pattern (others are allowed and recorded).

Refused operations raise ``PermissionError`` inside the script and are logged; everything is written as JSON
lines that the sandbox returns in ``SandboxResult.trace``.

Limits, stated plainly: audit hooks see Python-level operations. Native code (``ctypes``, C extensions) can
bypass them, which is why ``ctypes`` loading is recorded, and why the sandbox's OS-level isolation (low integrity
and Job Object on Windows) stays underneath this layer.
"""

from __future__ import annotations

import json
import re
import shlex
import sys
from pathlib import Path
from typing import Any

BOOT_NAME = "_aips_trace_boot.py"
LOG_NAME = "_aips_trace.jsonl"

BOOT = r'''
import json, os, re, runpy, sys
LOG = sys.argv[1]
ALLOW = [os.path.realpath(p) for p in sys.argv[2].split(os.pathsep) if p]
NET = sys.argv[3] == "1"
MODE = sys.argv[4]
REST = sys.argv[5:]
sys.dont_write_bytecode = True
_fd = os.open(LOG, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
SECRET = re.compile(r"(?:^|[/\\])(?:\.env(?!\.(?:example|sample|template|dist))(?:\.\w+)?|id_(?:rsa|ed25519|ecdsa|dsa)"
                    r"(?!\.pub)|\.netrc|\.git-credentials|credentials(?:\.json)?|\.pgpass)$|[/\\]\.(?:ssh|aws|gnupg|kube)[/\\]",
                    re.I)
DANGER = re.compile(r"rm\s+-[a-z]*r[a-z]*f|rm\s+-[a-z]*f[a-z]*r|remove-item[^|;]*-recurse|\bformat\s+[a-z]:|"
                    r"rd\s+/s|del\s+/[sfq]|mkfs|\bdd\b.*of=/dev/|(?:curl|wget)[^|]*\|\s*(?:ba|z)?sh|\biex\b", re.I)
_busy = [False]


def _log(ev, detail, blocked):
    try:
        os.write(_fd, (json.dumps({"event": ev, "detail": str(detail)[:300], "blocked": blocked}) + "\n").encode())
    except Exception:
        pass


def _inside(p):
    try:
        rp = os.path.realpath(os.fspath(p))
    except Exception:
        return False
    return any(rp == a or rp.startswith(a.rstrip(os.sep) + os.sep) for a in ALLOW)


def _refuse(ev, detail):
    _log(ev, detail, True)
    raise PermissionError(f"AIPS trace: {ev} refused ({str(detail)[:120]})")


WRITE_FLAGS = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND


def hook(ev, args):
    if _busy[0]:
        return
    _busy[0] = True
    try:
        if ev == "open":
            path, mode, flags = (list(args) + [None, None, None])[:3]
            if isinstance(path, int) or path is None:
                return
            p = os.fspath(path) if not isinstance(path, (str, bytes)) else path
            p = p.decode() if isinstance(p, bytes) else p
            writing = (isinstance(mode, str) and any(c in mode for c in "wax+")) or (
                isinstance(flags, int) and flags & WRITE_FLAGS)
            if SECRET.search(os.path.realpath(p)):
                _refuse("read-secret", p)
            if writing and not _inside(p):
                _refuse("write-outside-jail", p)
        elif ev in ("os.remove", "os.rmdir", "os.truncate", "os.chmod", "os.chown", "shutil.rmtree", "os.unlink"):
            target = args[0] if args else ""
            if not isinstance(target, int) and not _inside(target):
                _refuse(ev, target)
            _log(ev, target, False)
        elif ev in ("os.rename", "os.replace", "shutil.move", "shutil.copytree", "shutil.copyfile", "os.link",
                    "os.symlink"):
            for target in args[:2]:
                if isinstance(target, (str, bytes, os.PathLike)) and not _inside(target):
                    _refuse(ev, target)
        elif ev in ("socket.connect", "socket.connect_ex", "socket.sendto", "socket.sendmsg"):
            addr = args[1] if len(args) > 1 else args
            host = addr[0] if isinstance(addr, tuple) and addr else str(addr)
            local = str(host) in ("127.0.0.1", "::1", "localhost") or str(host).startswith("127.")
            if not NET and not local:
                _refuse("network", addr)
            _log(ev, addr, False)
        elif ev == "socket.getaddrinfo":
            host = args[0] if args else ""
            if not NET and host not in ("localhost", "127.0.0.1", "::1", None, b"localhost"):
                _refuse("network-lookup", host)
        elif ev in ("subprocess.Popen", "os.system", "os.exec", "os.posix_spawn", "os.spawn", "os.startfile"):
            cmd = args[1] if ev == "subprocess.Popen" and len(args) > 1 else (args[0] if args else "")
            text = " ".join(map(str, cmd)) if isinstance(cmd, (list, tuple)) else str(cmd)
            if DANGER.search(text):
                _refuse("dangerous-process", text)
            _log(ev, text, False)
        elif ev == "ctypes.dlopen":
            _log(ev, args[0] if args else "", False)
    finally:
        _busy[0] = False


sys.addaudithook(hook)
if MODE == "-c":
    sys.argv = ["-c"] + REST[1:]
    exec(compile(REST[0], "<string>", "exec"), {"__name__": "__main__"})
else:
    sys.argv = REST
    runpy.run_path(REST[0], run_name="__main__")
'''

_PY = re.compile(r"^\s*(?:python(?:3(?:\.\d+)?)?|py)(?:\.exe)?\s+(.*)$", re.IGNORECASE | re.S)


def wrap(command: str, jail_work: Path, extra_allowed: list[Path], network: bool) -> tuple[str, Path] | None:
    """If ``command`` is a plain ``python script.py ...`` or ``python -c "..."`` call, return the traced command
    and the log path. Pipelines and compound commands are left alone (OS-level isolation still applies)."""
    m = _PY.match(command)
    if not m or any(op in command for op in ("|", "&&", "||", ";", "`", "$(")):
        return None
    try:
        if sys.platform == "win32":
            # cmd.exe keeps backslashes (C:\Users\...), so split without POSIX escapes and strip one quote layer
            parts = [p[1:-1] if len(p) >= 2 and p[0] == p[-1] and p[0] in "\"'" else p
                     for p in shlex.split(m.group(1), posix=False)]
        else:
            parts = shlex.split(m.group(1), posix=True)
    except ValueError:
        return None
    while parts and parts[0].startswith("-") and parts[0] not in ("-c",):
        if parts[0] in ("-m",):            # module runs are not wrapped
            return None
        parts.pop(0)
    if not parts:
        return None
    if parts[0] == "-c":
        mode, rest = "-c", parts[1:]
        if not rest:
            return None
    else:
        mode, rest = "file", parts
    boot = jail_work.parent / BOOT_NAME
    log = jail_work.parent / LOG_NAME
    boot.write_text(BOOT, encoding="utf-8")
    allowed = [jail_work, *extra_allowed]
    q = (lambda s: '"' + s.replace('"', '\\"') + '"') if sys.platform == "win32" else shlex.quote
    argv = [sys.executable, "-I", str(boot), str(log), ";".join(str(a) for a in allowed) if sys.platform == "win32"
            else ":".join(str(a) for a in allowed), "1" if network else "0", mode, *rest]
    return " ".join(q(a) for a in argv), log


def read_log(log: Path) -> list[dict[str, Any]]:
    try:
        lines = log.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []
    out = []
    for ln in lines:
        try:
            out.append(json.loads(ln))
        except ValueError:
            continue
    return out
