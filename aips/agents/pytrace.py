"""Runtime tracing for every Python process in the sandbox (PEP 578 audit hooks).

Static analysis reads what a script *says*; some behaviour is only decided while it runs (a function looked up
by a computed name, a module imported by a built string). The sandbox therefore installs an audit hook into
**every** Python interpreter that starts inside the jail, two ways:

* a ``sitecustomize`` module on ``PYTHONPATH``, loaded by Python at start-up, covers pipelines
  (``python evil.py | cat``), compound commands, ``python -m``, and child processes started by other programs;
* a bootstrap wrapper covers plain ``python script.py`` / ``python -c`` calls even when they pass ``-I``, ``-E`` or
  ``-S`` (flags that skip ``sitecustomize``). Those flags inside a pipeline or compound command are refused by
  the guard's ``python_isolated`` rule.

Every sensitive operation raises an audit event that the hook sees and can refuse:

* writing, deleting, renaming or chmod-ing anything outside the jail;
* reading credential files (``.env``, SSH keys, cloud credentials ...) unless a zero-trust token granted them;
* any network connection that is not loopback, unless network is allowed or the host was granted;
* starting a process whose command matches a destructive pattern (others are allowed and recorded);
* the EVM-style lock: inbound sensitive reads and outbound network can't both happen. The lock is shared by
  every traced process in the jail through marker files, so splitting the read and the send across two
  processes doesn't help.

Refused operations raise ``PermissionError`` inside the script and are logged as JSON lines that the sandbox
returns in ``SandboxResult.trace``.

Limits, stated plainly: audit hooks see Python-level operations. Native code (``ctypes``, C extensions,
compiled binaries) can bypass them. That's why the sandbox puts kernel-level confinement underneath on every
platform: low integrity + Job Object on Windows, Landlock on Linux, ``sandbox-exec`` on macOS.
"""

from __future__ import annotations

import json
import os
import re
import shlex
import sys
from pathlib import Path
from typing import Any

BOOT_NAME = "_aips_trace_boot.py"
SITE_DIR = "_aips_py"
TRACE_DIR = "_trace"
LOG_NAME = "trace.jsonl"
GRANTS_NAME = "_aips_grants.json"

# Configured entirely from the environment, so it works in every interpreter that loads it.
HOOK = r'''
import json, os, re, socket, sys
_cfg = os.environ.get("AIPS_TRACE_LOG")
if _cfg and not getattr(sys, "_aips_traced", False):
    sys._aips_traced = True
    LOG = _cfg
    ALLOW = [os.path.realpath(p) for p in os.environ.get("AIPS_TRACE_ALLOW", "").split(os.pathsep) if p]
    STATE_DIR = os.environ.get("AIPS_TRACE_STATE", "")
    try:
        with open(os.environ["AIPS_TRACE_GRANTS"], encoding="utf-8") as _f:
            G = json.load(_f)
    except Exception:
        G = {}
    NET = bool(G.get("net_all"))
    HOSTS = {str(h).lower() for h in G.get("net_hosts", [])}
    SECRETS = {os.path.realpath(p) for p in G.get("read_secrets", [])}
    EXCL = bool(G.get("exclusive", False))
    sys.dont_write_bytecode = True
    _fd = os.open(LOG, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    SECRET = re.compile(r"(?:^|[/\\])(?:\.env(?!\.(?:example|sample|template|dist))(?:\.\w+)?|id_(?:rsa|ed25519|ecdsa|dsa)"
                        r"(?!\.pub)|\.netrc|\.git-credentials|credentials(?:\.json)?|\.pgpass)$|[/\\]\.(?:ssh|aws|gnupg|kube)[/\\]",
                        re.I)
    DANGER = re.compile(r"rm\s+-[a-z]*r[a-z]*f|rm\s+-[a-z]*f[a-z]*r|remove-item[^|;]*-recurse|\bformat\s+[a-z]:|"
                        r"rd\s+/s|del\s+/[sfq]|mkfs|\bdd\b.*of=/dev/|(?:curl|wget)[^|]*\|\s*(?:ba|z)?sh|\biex\b", re.I)
    _busy = [False]
    WRITE_FLAGS = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND

    def _log(ev, detail, blocked):
        try:
            os.write(_fd, (json.dumps({"event": ev, "detail": str(detail)[:300], "blocked": blocked,
                                       "pid": os.getpid()}) + "\n").encode())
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

    def _state(side):                      # the lock is shared by every traced process in this jail
        return bool(STATE_DIR) and os.path.exists(os.path.join(STATE_DIR, "_lock_" + side))

    def _set_state(side):
        if STATE_DIR:
            try:
                os.close(os.open(os.path.join(STATE_DIR, "_lock_" + side), os.O_CREAT | os.O_WRONLY, 0o600))
            except OSError:
                pass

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
                rp = os.path.realpath(p)
                if SECRET.search(rp) or rp in SECRETS:
                    if rp not in SECRETS:
                        _refuse("read-secret", p)
                    if EXCL and _state("outbound"):
                        _refuse("gate-lock: secret read after the network was used", p)
                    _set_state("inbound")
                    _log("secret-read (token granted)", p, False)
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
                if not local:
                    if not (NET or str(host).lower() in HOSTS):
                        _refuse("network", addr)
                    if EXCL and _state("inbound"):
                        _refuse("gate-lock: network after reading sensitive data", addr)
                    _set_state("outbound")
                _log(ev, addr, False)
            elif ev == "socket.getaddrinfo":
                host = args[0] if args else ""
                h = host.decode() if isinstance(host, bytes) else str(host or "")
                if h.lower() not in ("localhost", "127.0.0.1", "::1", "", "none"):
                    if not (NET or h.lower() in HOSTS):
                        _refuse("network-lookup", h)
                    if EXCL and _state("inbound"):
                        _refuse("gate-lock: network lookup after reading sensitive data", h)
                    _set_state("outbound")
                    if not NET:
                        try:
                            for info in socket.getaddrinfo(h, None):
                                HOSTS.add(str(info[4][0]).lower())
                        except OSError:
                            pass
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
'''

# Loaded by Python from PYTHONPATH in every interpreter started inside the jail.
SITE = HOOK + r'''
# chain to any real sitecustomize further down sys.path
'''

BOOT = HOOK + r'''
import runpy
_mode, _rest = sys.argv[1], sys.argv[2:]
if _mode == "-c":
    sys.argv = ["-c"] + _rest[1:]
    exec(compile(_rest[0], "<string>", "exec"), {"__name__": "__main__"})
else:
    sys.argv = _rest
    runpy.run_path(_rest[0], run_name="__main__")
'''

_PY = re.compile(r"^\s*(?:python(?:3(?:\.\d+)?)?|py)(?:\.exe)?\s+(.*)$", re.IGNORECASE | re.S)


def prepare(jail: Path, work: Path, grants: dict[str, Any] | None, network: bool) -> dict[str, str]:
    """Write the tracing files into the jail and return the environment that turns tracing on for every
    Python process started there."""
    site = jail / SITE_DIR
    site.mkdir(exist_ok=True)
    (site / "sitecustomize.py").write_text(SITE, encoding="utf-8")
    trace = jail / TRACE_DIR
    trace.mkdir(exist_ok=True)
    g = {"net_all": bool(network), "net_hosts": [], "read_secrets": [], "exclusive": False}
    g.update(grants or {})
    (jail / GRANTS_NAME).write_text(json.dumps(g), encoding="utf-8")
    (jail / BOOT_NAME).write_text(BOOT, encoding="utf-8")
    allowed = [work, jail / "tmp", jail / "home", trace]
    return {"PYTHONPATH": str(site), "AIPS_TRACE_LOG": str(trace / LOG_NAME),
            "AIPS_TRACE_ALLOW": os.pathsep.join(str(a) for a in allowed),
            "AIPS_TRACE_GRANTS": str(jail / GRANTS_NAME), "AIPS_TRACE_STATE": str(trace)}


def wrap(command: str, jail: Path) -> str | None:
    """A plain ``python script.py ...`` / ``python -c "..."`` call is started through the bootstrap, so it is
    traced even with ``-I``, ``-E`` or ``-S``. Anything else is traced through ``sitecustomize``."""
    m = _PY.match(command)
    if not m or any(op in command for op in ("|", "&", ";", "`", "$(", ">", "<", "\n")):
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
        if parts[0] in ("-m",):            # module runs are traced through sitecustomize instead
            return None
        parts.pop(0)
    if not parts:
        return None
    mode, rest = ("-c", parts[1:]) if parts[0] == "-c" else ("file", parts)
    if mode == "-c" and not rest:
        return None
    q = (lambda s: '"' + s.replace('"', '\\"') + '"') if sys.platform == "win32" else shlex.quote
    argv = [sys.executable, "-I", str(jail / BOOT_NAME), mode, *rest]
    return " ".join(q(a) for a in argv)


def log_path(jail: Path) -> Path:
    return jail / TRACE_DIR / LOG_NAME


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
