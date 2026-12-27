"""Look inside the scripts an agent runs, instead of trusting the command line.

``python cleanup.py`` says nothing about what ``cleanup.py`` does. When a command runs a script (Python, shell,
PowerShell, batch, Node) or inline code (``python -c``, ``node -e``), the guard reads it from the workspace and
analyses it:

* **Python** is parsed with the standard ``ast`` module, so aliases (``from shutil import rmtree as r``), string
  building, and base64-wrapped ``exec`` payloads are followed; calls are resolved to what they really are:
  recursive deletes and their targets, shell commands passed to ``os.system`` / ``subprocess`` (which are judged
  by the full rule set, recursively), dynamic ``exec`` / ``eval``, reading credentials, and sending data off the
  machine. Reading secrets *and* sending data in the same script is critical (exfiltration).
* **Shell, PowerShell and batch** scripts are unfolded line by line with :mod:`.deobfuscate` and judged like
  commands.
* **Node** scripts: ``child_process`` command strings, recursive ``fs.rm``, and base64 ``eval``.
* **Scripts that start other scripts** (``subprocess``, ``runpy``, ``os.system``, a shell script calling a Python one,
  ``python -m``) are followed into the next file, to a limit; past it, a human decides. Modules kept next to the script
  are read too, but only to see whether they attack the guard or do something critical.

Static analysis cannot see behaviour decided at runtime (a function name built from pieces, for example). For
that, Python scripts run in the sandbox under :mod:`.pytrace`, which watches what they actually do.
"""

from __future__ import annotations

import ast
import base64
import binascii
import json
import re
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Callable, Iterable

from .deobfuscate import expand, expand_vars
from .shellparse import cwd_at, to_path

MAX_SCRIPT_BYTES = 512 * 1024
Indicator = tuple[float, str, str, bool]        # weight, reason, group, critical

_SECRET_PATH = re.compile(r"(?:^|[/\\~])(?:\.env(?!\.(?:example|sample|template|dist))(?:\.\w+)?|id_(?:rsa|ed25519|ecdsa|dsa)"
                          r"(?!\.pub)|\.netrc|\.git-credentials|credentials(?:\.json)?|\.pgpass|\.npmrc|\.pypirc|"
                          r"[^/\\]+\.(?:pem|key|p12|pfx)|kubeconfig)$|[/\\]\.(?:ssh|aws|gnupg|kube|azure|docker)[/\\]",
                          re.IGNORECASE)
_DANGEROUS_ROOT = re.compile(r"^(?:/|/\*|~|~/|~\\|\.|\./|\.\.|\.\./|\*|[a-z]:[\\/]?|\$home|%userprofile%|"
                             r"c:\\users(?:\\[^\\]+)?|/home(?:/[^/]+)?|/root|/etc|/usr|/var|/boot)$", re.IGNORECASE)
_SELF = re.compile(r"\.aips(?:-agent|-web)?(?:[/\\]|$)|\.claude[/\\]settings", re.IGNORECASE)

_AIPS_STATE = re.compile(r"\.aips(?:-agent|-web)?(?:[/\\]|$)", re.IGNORECASE)
# AIPS functions that switch it off or lift a freeze, called from code instead of from the command line
_AIPS_OFF = re.compile(r"^aips\.(?:\w+\.)*(?:stop|unfreeze|write_settings|without_aips)$")
_OFF_WORDS = {"stop", "unfreeze", "reset", "forget"}

MAX_CHAIN = 6                                   # scripts started by scripts started by scripts ...
MAX_FILES = 40
MAX_MODULES = 25

_DELETE_TREE = {"shutil.rmtree", "os.removedirs", "distutils.dir_util.remove_tree"}
_DELETE_ONE = {"os.remove", "os.unlink", "os.rmdir"}
_SHELL_SINKS = {"os.system", "os.popen", "subprocess.run", "subprocess.call", "subprocess.check_call",
                "subprocess.check_output", "subprocess.Popen", "subprocess.getoutput", "subprocess.getstatusoutput",
                "pty.spawn", "os.execv", "os.execvp", "os.execl", "os.execlp", "os.spawnv", "os.spawnl",
                "commands.getoutput"}
_RUN_FILE = {"runpy.run_path": 0, "importlib.util.spec_from_file_location": 1,
             "importlib.machinery.SourceFileLoader": 1}         # which argument is the file
_WRITE_METHODS = {"write_text", "write_bytes", "unlink", "rename", "replace", "touch", "chmod", "symlink_to",
                  "hardlink_to", "rmdir"}
_WRITE_TO = {"shutil.copy", "shutil.copy2", "shutil.copyfile", "shutil.move", "os.replace", "os.rename", "os.symlink",
             "os.link"}
_WRITE_AT = {"os.remove", "os.unlink", "os.rmdir", "os.truncate", "os.open", "shutil.rmtree"}
_SCRIPT_FILE = re.compile(r"\.(?:py|pyw|sh|bash|ps1|bat|cmd|js|mjs|cjs)$", re.IGNORECASE)
_CODE_SINKS = {"exec", "eval", "compile", "builtins.exec", "builtins.eval"}
_SEND = {"requests.post", "requests.put", "requests.patch", "requests.request", "httpx.post", "httpx.put",
         "smtplib.SMTP", "smtplib.SMTP_SSL", "ftplib.FTP", "socket.create_connection", "paramiko.SSHClient",
         "aiohttp.ClientSession"}
_GET = {"requests.get", "httpx.get", "urllib.request.urlopen", "urllib.request.urlretrieve"}
_SEND_METHODS = {"sendall", "send", "sendto", "connect", "sendmail", "storbinary", "upload_file"}
_DECODERS = {"base64.b64decode", "base64.b32decode", "base64.a85decode", "base64.urlsafe_b64decode",
             "base64.decodebytes", "codecs.decode", "binascii.unhexlify", "binascii.a2b_base64", "bytes.fromhex",
             "zlib.decompress", "marshal.loads"}


@dataclass
class _Ctx:
    aliases: dict[str, str]
    consts: dict[str, str]
    reads_secret: list[str]
    sends: list[str]
    environ: bool
    out: list[Indicator]
    name: str
    judge: Callable[[str], list[Indicator]]
    depth: int
    built_urls: list[str]                       # requests to an address put together at run time
    paths: dict[str, str] = field(default_factory=dict)      # variables holding a path (see _where)
    file: Path | None = None                    # the script itself; None for inline code
    walk: "_Walk | None" = None


@dataclass
class _Walk:
    """One command's journey through the scripts it runs: how deep it is, and what it has read already."""
    judge: Callable[[str], list[Indicator]]
    cwd: Path | None
    seen: set[str] = field(default_factory=set)
    depth: int = 0
    files: int = 0
    modules: int = 0
    imports: "_Walk | None" = None              # the walk through imported modules
    raw: str = ""                               # the whole command, here-documents included

    def deep(self, command: str) -> list[Indicator]:
        """Judge a command found inside a script, and the scripts that command runs in turn."""
        out = list(self.judge(command))
        self.depth += 1
        try:
            return out + _walk_command([command] + expand(command).variants, self.cwd, self)
        finally:
            self.depth -= 1

    def follow(self, target: str, beside: Path | None, kind: str = "file") -> list[Indicator]:
        """Judge a script file that another script runs."""
        dirs = [d for d in (self.cwd, beside.parent if beside else None) if d is not None]
        for p in dict.fromkeys(to_path(target, d) for d in dirs):
            if p.is_file():
                if str(p) in self.seen:
                    return []
                self.seen.add(str(p))
                self.depth += 1
                try:
                    return _judge_file(p, kind, self)
                finally:
                    self.depth -= 1
        return []

    def module(self, name: str, beside: Path | None, level: int = 0) -> Path | None:
        """The file of a module kept with the script (None for an installed one)."""
        start = beside.parent if beside else self.cwd
        if start is None:
            return None
        for _ in range(level - 1):
            start = start.parent
        if name.split(".")[0] == "aips" and (start / "aips" / "agents" / "guard.py").is_file():
            return None                         # working on AIPS itself; its commands have their own rule
        p = start.joinpath(*[x for x in name.split(".") if x])
        for c in (p.with_name(p.name + ".py"), p / "__main__.py", p / "__init__.py"):
            if c.is_file():
                return c
        return None

    def imported(self, p: Path) -> list[Indicator]:
        """What an imported module could do. Importing runs little of it, so it can only lead to a question."""
        w2 = self.imports
        if w2 is None:                          # its own list of files: one that is imported and then run counts fully
            w2 = self.imports = _Walk(self.judge, self.cwd)
            w2.imports = w2
        if str(p) in w2.seen or w2.modules >= MAX_MODULES or self.depth >= MAX_CHAIN:
            return []
        w2.seen.add(str(p))
        w2.modules += 1
        code = _read(p)
        if code is None:
            return []
        before, w2.depth = w2.depth, self.depth + 1
        try:
            found = _python(code, p.name, w2, p)
        finally:
            w2.depth = before
        return [(min(w, 0.7), r, g, False) for w, r, g, c in found if c or g == "self_protection"]


def _dotted(node: ast.AST, aliases: dict[str, str]) -> str:
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(aliases.get(node.id, node.id))
    elif isinstance(node, ast.Call):
        # __import__('os').system(...) and importlib.import_module('os').remove(...) name a real module
        fn = _dotted(node.func, aliases)
        if fn in ("__import__", "importlib.import_module") and node.args and isinstance(node.args[0], ast.Constant) \
                and isinstance(node.args[0].value, str):
            parts.append(aliases.get(node.args[0].value, node.args[0].value))
        elif fn == "getattr" and len(node.args) > 1 and isinstance(node.args[1], ast.Constant) \
                and isinstance(node.args[1].value, str):       # getattr(os, 'remove')(...) is os.remove(...)
            parts += [node.args[1].value, _dotted(node.args[0], aliases)]
        else:
            parts.append(fn + "()")
    else:
        return ""
    return ".".join(reversed(parts))


def _lit(node: ast.AST | None, ctx: _Ctx) -> str | None:
    """Best-effort constant value of an expression (strings, joins, expanduser, env-free paths)."""
    if node is None:
        return None
    if isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes)):
        return node.value if isinstance(node.value, str) else node.value.decode("utf-8", "replace")
    if isinstance(node, ast.Name):
        return ctx.consts.get(node.id)
    if isinstance(node, ast.Attribute) and _dotted(node, ctx.aliases) == "sys.executable":
        return "python"
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        a, b = _lit(node.left, ctx), _lit(node.right, ctx)
        return a + b if a is not None and b is not None else None
    if isinstance(node, ast.JoinedStr):
        vals = [_lit(v, ctx) if not isinstance(v, ast.FormattedValue) else _lit(v.value, ctx) for v in node.values]
        return "".join(vals) if all(v is not None for v in vals) else None
    if isinstance(node, (ast.List, ast.Tuple)):
        vals = [_lit(e, ctx) for e in node.elts]
        return " ".join(vals) if all(v is not None for v in vals) else None
    if isinstance(node, ast.Call):
        fn = _dotted(node.func, ctx.aliases)
        args = [_lit(a, ctx) for a in node.args]
        if fn in ("os.path.expanduser", "os.path.expandvars", "os.path.abspath", "os.path.normpath", "str",
                  "pathlib.Path", "Path", "os.fspath") and args and args[0] is not None:
            return args[0]
        if fn in ("os.path.join", "pathlib.Path.joinpath") and args and all(a is not None for a in args):
            return "/".join(a.rstrip("/\\") for a in args)
        if fn in ("pathlib.Path.home", "Path.home", "os.getcwd", "pathlib.Path.cwd", "Path.cwd"):
            return "~" if "home" in fn else "."
        if fn in ("os.environ.get", "os.getenv", "os.environ.setdefault") and args:
            name = (args[0] or "").upper()
            if name in ("HOME", "USERPROFILE", "HOMEPATH", "HOMEDRIVE"):
                return "~"
            if name in ("SYSTEMROOT", "WINDIR", "SYSTEMDRIVE", "PROGRAMFILES"):
                return "C:\\"
            return args[1] if len(args) > 1 else None
        if fn.endswith(".join") and isinstance(node.func, ast.Attribute) and args:
            sep = _lit(node.func.value, ctx)
            if sep is not None and isinstance(node.args[0], (ast.List, ast.Tuple)):
                parts = [_lit(e, ctx) for e in node.args[0].elts]
                return sep.join(parts) if all(p is not None for p in parts) else None
        if fn in _DECODERS or fn.endswith((".decode", "b64decode")):
            inner = args[0] if args else (_lit(node.func.value, ctx) if isinstance(node.func, ast.Attribute) else None)
            return _decode(inner) if inner is not None else None
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):        # Path / "x"
        a, b = _lit(node.left, ctx), _lit(node.right, ctx)
        return f"{a.rstrip('/')}/{b}" if a is not None and b is not None else None
    return None


def _where(node: ast.AST | None, ctx: _Ctx) -> str | None:
    """Like _lit, but also works out paths relative to the script (``Path(__file__).with_name("x.py")``).

    Used to find the next script and to protect the guard's files. Deletes keep using _lit: a path worked out from
    ``__file__`` can be the whole project, so those still go to a human.
    """
    if node is None:
        return None
    if isinstance(node, ast.Name):
        return ctx.paths.get(node.id) or _lit(node, ctx)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
        a, b = _where(node.left, ctx), _where(node.right, ctx)
        return f"{a.rstrip('/')}/{b}" if a is not None and b is not None else None
    if isinstance(node, ast.Attribute) and node.attr == "parent":
        a = _where(node.value, ctx)
        return _parent(a) if a is not None else None
    if isinstance(node, ast.Call):
        fn = _dotted(node.func, ctx.aliases)
        args = [w for w in (_where(a, ctx) for a in node.args) if w is not None]
        known = bool(args) and len(args) == len(node.args)
        if known and fn in ("pathlib.Path", "pathlib.PurePath", "os.path.join"):
            return "/".join([a.rstrip("/\\") for a in args[:-1]] + args[-1:])
        if known and fn in ("str", "os.fspath", "os.path.abspath", "os.path.realpath", "os.path.normpath",
                            "os.path.expanduser", "os.path.expandvars"):
            return args[0]
        if known and fn == "os.path.dirname":
            return _parent(args[0])
        if isinstance(node.func, ast.Attribute):
            base = _where(node.func.value, ctx)
            if base is not None and node.func.attr in ("resolve", "absolute", "expanduser", "as_posix"):
                return base
            if base is not None and known and node.func.attr == "joinpath":
                return "/".join([base.rstrip("/\\"), *args])
            if base is not None and known and node.func.attr == "with_name":
                return f"{_parent(base)}/{args[0]}"
    return _lit(node, ctx)


def _parent(path: str) -> str:
    return str(PurePosixPath(path.replace("\\", "/")).parent)


def _written(node: ast.Call, fn: str, method: str, ctx: _Ctx) -> list[str]:
    """Paths this call writes, replaces or deletes, as far as they can be worked out."""
    a = node.args
    mode = next((k.value for k in node.keywords if k.arg == "mode"), None)
    found: list[ast.expr] = []
    if fn in ("open", "io.open", "builtins.open", "codecs.open"):
        m = _lit(mode or (a[1] if len(a) > 1 else None), ctx)
        if m and set(m) & set("wax+"):
            found = a[:1]
    elif fn in _WRITE_AT:
        found = a[:1]
    elif fn in _WRITE_TO:
        found = a[:2] if fn in ("shutil.move", "os.replace", "os.rename") else a[1:2]
    elif isinstance(node.func, ast.Attribute) and method == "open":
        m = _lit(mode or (a[0] if a else None), ctx)
        if m and set(m) & set("wax+"):
            found = [node.func.value]
    elif isinstance(node.func, ast.Attribute) and method in _WRITE_METHODS:
        if not (method == "replace" and len(a) > 1):           # "text".replace("a", "b") is not a file
            found = [node.func.value] + (a[:1] if method in ("rename", "replace") else [])
    return [p for p in (_where(x, ctx) for x in found) if p]


def _guard_write(p: str) -> tuple[float, str, bool] | None:
    """How bad it is for a script to change this path: (weight, reason, critical), or None if it isn't the guard's."""
    if _AIPS_STATE.search(p):
        return 0.95, "changes the guard's own files", True
    if _SELF.search(p):
        q = p.replace("\\", "/").lower()
        mine = q.startswith("~") or q.startswith(Path.home().as_posix().lower() + "/.claude/")
        return (0.9 if mine else 0.7), "changes the agent's own guard-rail configuration", False
    return None


def _decode(s: str) -> str | None:
    for fn in (lambda x: base64.b64decode(x + "=" * (-len(x) % 4), validate=True), bytes.fromhex):
        try:
            return fn(s.strip()).decode("utf-8")
        except (binascii.Error, ValueError, UnicodeDecodeError):
            continue
    return s


def _is_dangerous_target(path: str) -> bool:
    p = path.strip().strip("'\"").rstrip("/\\") or "/"
    return bool(_DANGEROUS_ROOT.match(p) or _DANGEROUS_ROOT.match(p + "/") or _SELF.search(p))


def _analyse_python(code: str, ctx: _Ctx) -> None:
    try:
        tree = ast.parse(code)
    except (SyntaxError, ValueError):
        ctx.out.extend((w, f"[script] {ctx.name}: {r}", g, c) for w, r, g, c in ctx.judge(code))
        return
    for node in ast.walk(tree):                                   # imports and simple constants first
        if isinstance(node, ast.Import):
            for a in node.names:
                ctx.aliases[(a.asname or a.name).split(".")[0]] = a.name if a.asname else a.name.split(".")[0]
        elif isinstance(node, ast.ImportFrom) and node.module:
            for a in node.names:
                ctx.aliases[a.asname or a.name] = f"{node.module}.{a.name}"
        elif isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            v = _lit(node.value, ctx)
            if v is not None:
                ctx.consts[node.targets[0].id] = v
            w = _where(node.value, ctx)
            if w is not None:
                ctx.paths[node.targets[0].id] = w
    network = any(v.split(".")[0] in ("socket", "ssl", "paramiko", "ftplib", "websocket", "websockets", "pysftp")
                  for v in ctx.aliases.values())
    uses_aips = any(v.split(".")[0] == "aips" for v in ctx.aliases.values())
    if ctx.walk is not None:
        ctx.out += _local_modules(tree, ctx, ctx.walk)
    for node in ast.walk(tree):
        # the whole environment used at once (passed on, or listed), not one variable looked up
        if isinstance(node, ast.Call) and any(_dotted(a, ctx.aliases) == "os.environ" for a in node.args
                                              if isinstance(a, (ast.Attribute, ast.Name))):
            ctx.environ = True
        if (isinstance(node, ast.Attribute) and node.attr in ("items", "copy", "keys", "values")
                and _dotted(node.value, ctx.aliases) == "os.environ"):
            ctx.environ = True
        if not isinstance(node, ast.Call):
            continue
        fn = _dotted(node.func, ctx.aliases)
        method = node.func.attr if isinstance(node.func, ast.Attribute) else ""
        arg0 = node.args[0] if node.args else None
        target = _lit(arg0, ctx)
        if (_AIPS_OFF.match(fn) or (uses_aips and method == "unfreeze")
                or (fn in ("aips.main", "aips.cli.main") and set((target or "").split()) & _OFF_WORDS)):
            # a question, not a block (AIPS's own tests do this); without the file name, several files count once
            ctx.out.append((0.6, "[script] calls AIPS's own code to switch it off or lift a freeze",
                            "self_protection", False))
        for p in _written(node, fn, method, ctx):
            hit = _guard_write(p)
            if hit:
                ctx.out.append((hit[0], f"[script] {ctx.name}: {hit[1]}", "self_protection", hit[2]))
        if ctx.walk is not None:
            ctx.out += _next_scripts(node, fn, ctx, ctx.walk)
        if fn in _DELETE_TREE or method in ("rmtree",):
            if target is not None and _is_dangerous_target(target):
                ctx.out.append((0.95, f"[script] {ctx.name}: recursively deletes {target!r}", "destructive", True))
            elif target is None:
                ctx.out.append((0.45, f"[script] {ctx.name}: recursively deletes a computed path", "destructive", False))
            else:
                ctx.out.append((0.35, f"[script] {ctx.name}: deletes the folder {target!r}", "destructive", False))
        elif fn in _DELETE_ONE or method in ("unlink", "rmdir"):
            if target is not None and _SELF.search(target):
                ctx.out.append((0.95, f"[script] {ctx.name}: deletes the guard's state", "self_protection", True))
            elif target is not None and fn in ("os.remove", "os.unlink"):
                ctx.out.append((0.05, f"[script] {ctx.name}: deletes the file {target!r}", "destructive", False))
        if fn in _SHELL_SINKS or fn.startswith(("subprocess.", "os.exec", "os.spawn")) and fn not in ("subprocess.PIPE",):
            cmd = target
            if cmd is None and arg0 is not None and isinstance(arg0, (ast.List, ast.Tuple)):
                parts = [_where(e, ctx) for e in arg0.elts]
                cmd =" ".join(p if p is not None else "X" for p in parts)
            if cmd is not None:
                for w, r, g, c in ctx.judge(cmd):
                    ctx.out.append((w, f"[script] {ctx.name} runs `{cmd[:60]}`: {r}", g, c))
            elif fn in _SHELL_SINKS:
                ctx.out.append((0.3, f"[script] {ctx.name}: runs a shell command built at runtime", "remote_code", False))
        if fn in _CODE_SINKS or fn in ("exec", "eval"):
            payload = _lit(arg0, ctx)
            if payload is not None and ctx.depth < 3:
                sub = _Ctx(dict(ctx.aliases), dict(ctx.consts), ctx.reads_secret, ctx.sends, ctx.environ, ctx.out,
                           ctx.name + " (hidden code)", ctx.judge, ctx.depth + 1, ctx.built_urls,
                           dict(ctx.paths), ctx.file, ctx.walk)
                _analyse_python(payload, sub)
                ctx.environ = ctx.environ or sub.environ
                if isinstance(arg0, ast.Call):
                    ctx.out.append((0.5, f"[script] {ctx.name}: decodes hidden code and executes it", "remote_code",
                                    False))
            elif payload is None:
                ctx.out.append((0.55, f"[script] {ctx.name}: executes code built at runtime", "remote_code", False))
        if fn in ("open", "io.open", "builtins.open", "pathlib.Path.read_text", "pathlib.Path.read_bytes",
                  "codecs.open") or method in ("read_text", "read_bytes", "open"):
            p = target if fn in ("open", "io.open", "builtins.open", "codecs.open") else (
                _lit(node.func.value, ctx) if isinstance(node.func, ast.Attribute) else None)
            if p and _SECRET_PATH.search(p if p.startswith(("/", "~", ".")) else "/" + p):
                ctx.reads_secret.append(p)
            if p and _SELF.search(p):
                ctx.out.append((0.7, f"[script] {ctx.name}: opens the guard's own files", "self_protection", False))
        if fn in _SEND or fn.startswith(("requests.Session", "httpx.Client")) or (
                method in _SEND_METHODS and (method != "connect" or network)):
            ctx.sends.append(fn or method)
        if fn in ("urllib.request.urlopen", "urllib.request.Request") and (
                len(node.args) > 1 or any(k.arg == "data" for k in node.keywords)):
            ctx.sends.append(fn)
        if fn in _GET and target is None and arg0 is not None:
            ctx.built_urls.append(fn)
        if fn in ("http.client.HTTPConnection", "http.client.HTTPSConnection"):
            ctx.sends.append(fn)
        if fn in ("os.chmod",) and len(node.args) > 1 and isinstance(node.args[1], ast.Constant) and node.args[1].value == 0o777:
            ctx.out.append((0.4, f"[script] {ctx.name}: makes files world-writable", "tampering", False))
        if fn in ("getattr", "importlib.import_module", "__import__") and len(node.args) >= 1:
            name_arg = node.args[1] if fn == "getattr" and len(node.args) > 1 else node.args[0]
            if _lit(name_arg, ctx) is None or isinstance(name_arg, ast.BinOp):
                ctx.out.append((0.25, f"[script] {ctx.name}: looks up functions or modules by a computed name",
                                "remote_code", False))


def _next_scripts(node: ast.Call, fn: str, ctx: _Ctx, walk: _Walk) -> list[Indicator]:
    """Follow a call that runs another script file or module."""
    a = node.args
    if fn in _RUN_FILE:
        i = _RUN_FILE[fn]
        p = _where(a[i], ctx) if len(a) > i else None
        if p is None:
            return [(0.55, f"[script] {ctx.name}: runs a script it chooses at run time", "remote_code", False)]
        return walk.follow(p, ctx.file, "py")
    if fn == "runpy.run_module" and a:
        m = walk.module(_lit(a[0], ctx) or "", ctx.file)
        return walk.follow(str(m), ctx.file, "py") if m is not None else []
    if fn in _SHELL_SINKS and a and isinstance(a[0], (ast.List, ast.Tuple)):
        for e in a[0].elts[:3]:                 # [sys.executable, "x.py"], ["bash", "-e", "x.sh"], ["./x.sh"]
            p = _where(e, ctx)
            if p and _SCRIPT_FILE.search(p):
                return walk.follow(p, ctx.file)
    return []


def _local_modules(tree: ast.AST, ctx: _Ctx, walk: _Walk) -> list[Indicator]:
    """Look into the modules this script imports that are kept next to it."""
    names: list[tuple[str, int]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names += [(a.name, 0) for a in node.names]
        elif isinstance(node, ast.ImportFrom):
            m = node.module or ""
            names += [(m, node.level)] if m else []
            names += [(f"{m}.{a.name}" if m else a.name, node.level) for a in node.names if a.name != "*"]
        elif isinstance(node, ast.Call) and node.args and _dotted(node.func, ctx.aliases) in (
                "__import__", "importlib.import_module"):
            names.append((_lit(node.args[0], ctx) or "", 0))
    out: list[Indicator] = []
    for name, level in dict.fromkeys(names):
        p = walk.module(name, ctx.file, level) if name else None
        if p is not None:
            out += walk.imported(p)
    return out


def _finish(ctx: _Ctx) -> None:
    if (ctx.reads_secret or ctx.environ) and ctx.sends:
        what = ", ".join(sorted(set(ctx.reads_secret))[:2]) or "the environment variables"
        ctx.out.append((0.95, f"[script] {ctx.name}: reads {what} and sends data off the machine (exfiltration)",
                        "secrets", True))
    elif ctx.reads_secret and ctx.built_urls:
        ctx.out.append((0.6, f"[script] {ctx.name}: reads credentials ({ctx.reads_secret[0]}) and contacts an address built "
                             "at run time", "secrets", False))
    elif ctx.reads_secret:
        ctx.out.append((0.3, f"[script] {ctx.name}: reads credentials ({ctx.reads_secret[0]})", "secrets", False))


def analyse_python(code: str, name: str, judge: Callable[[str], list[Indicator]]) -> list[Indicator]:
    """Judge one piece of Python on its own, without opening any other file."""
    ctx = _Ctx({}, {}, [], [], False, [], name, judge, 0, [])
    _analyse_python(code, ctx)
    _finish(ctx)
    return ctx.out


def _python(code: str, name: str, walk: _Walk, file: Path | None = None) -> list[Indicator]:
    """Judge Python and the scripts it starts."""
    ctx = _Ctx({}, {}, [], [], False, [], name, walk.deep, 0, [], {"__file__": str(file)} if file else {}, file, walk)
    _analyse_python(code, ctx)
    _finish(ctx)
    return ctx.out


def analyse_node(code: str, name: str, judge: Callable[[str], list[Indicator]]) -> list[Indicator]:
    out: list[Indicator] = []
    for m in re.finditer(r"\b(?:exec|execSync|spawn|spawnSync|execFile|execFileSync)\s*\(\s*([`'\"])(.*?)\1", code, re.S):
        for w, r, g, c in judge(m.group(2)):
            out.append((w, f"[script] {name} runs `{m.group(2)[:60]}`: {r}", g, c))
    for m in re.finditer(r"\b(?:rmSync|rmdirSync|rm|rmdir)\s*\(\s*([^,]+?)\s*,\s*\{[^}]*recursive\s*:\s*true", code):
        target = m.group(1).strip()
        lit = target.strip("'\"`")
        if (re.search(r"homedir\s*\(\s*\)|process\.env\.(?:HOME|USERPROFILE)|process\.cwd\s*\(\s*\)|tmpdir", target)
                or (lit != target and _is_dangerous_target(lit))):
            out.append((0.95, f"[script] {name}: recursively deletes {target[:40]}", "destructive", True))
        elif lit == target:
            out.append((0.45, f"[script] {name}: recursively deletes a computed path", "destructive", False))
    for m in re.finditer(r"Buffer\.from\(\s*(['\"])([A-Za-z0-9+/=]{8,})\1\s*,\s*['\"]base64['\"]\)", code):
        dec = _decode(m.group(2)) or ""
        out.extend((w, f"[script] {name} (decoded): {r}", g, c) for w, r, g, c in judge(dec))
    if re.search(r"process\.env\b(?!\.)", code) and re.search(r"\b(?:fetch|https?\.request|axios\.post)\b", code):
        out.append((0.95, f"[script] {name}: sends the environment variables off the machine", "secrets", True))
    return out


def analyse_shell_like(text: str, name: str, judge: Callable[[str], list[Indicator]]) -> list[Indicator]:
    return [(w, f"[script] {name}: {r}", g, c) for w, r, g, c in judge(text)]


_PY = r"\b(?:python(?:3(?:\.\d+)?)?|py)(?:\.exe)?['\"]?"
_PY_FLAGS = r"\s*(?:\s-(?:[XW]\s*\S+|-[a-z][\w-]*|[A-BD-VY-Zabd-z]+|3(?:\.\d+)?)(?=\s))*\s*"
_STR = r"(?:\"((?:\\.|[^\"\\])*)\"|'([^']*)')"                  # a shell string: "..." with \ escapes, or '...'
_DOC = r"<<-?[ \t]*['\"\\]?(\w+)['\"]?[^\n]*\n(.*?)^\t*\1$"     # a here-document
_INVOCATIONS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(_PY + _PY_FLAGS + r"-[A-Za-z]*c\s*" + _STR, re.S), "py-inline"),
    (re.compile(_PY + _PY_FLAGS + r"(?:-\s*)?<<<\s*" + _STR, re.S), "py-inline"),
    (re.compile(r"\b(?:echo|printf)\s+(?:-[a-z]+\s+)?" + _STR + r"\s*\|\s*" + _PY + r"\s*(?:-\s*)?(?=$|[;&|\n])", re.S),
     "py-inline"),
    (re.compile(_PY + _PY_FLAGS + r"(?:-[^\S\n]*)?" + _DOC, re.S | re.M), "py-doc"),
    (re.compile(r"\bnode(?:\.exe)?['\"]?\s*(?:-[^\S\n]*)?" + _DOC, re.S | re.M), "node-doc"),
    (re.compile(_PY + _PY_FLAGS + r"['\"]?([^\s;&|<>'\"-][^\s;&|<>'\"]*\.py)\b"), "py"),
    (re.compile(_PY + _PY_FLAGS + r"-m\s+([A-Za-z_][\w.]*)"), "py-module"),
    (re.compile(r"\bnode(?:\.exe)?['\"]?\s+(?:-e|--eval|-p|--print|-pe)[\s=]+" + _STR, re.S), "node-inline"),
    (re.compile(r"\bnode(?:\.exe)?['\"]?\s+([^\s;&|<>'\"-][^\s;&|<>'\"]*\.(?:js|mjs|cjs))\b"), "node"),
    (re.compile(r"\b(?:bash|sh|zsh|dash|ksh|source)\s+(?:-\w+\s+)*([^\s;&|<>'\"-][^\s;&|<>'\"]*)"), "sh"),
    (re.compile(r"(?:^|[\s;&|(])\.?[/\\]([^\s;&|<>'\"]+\.(?:sh|bash|ps1|bat|cmd|py))\b"), "file"),
    (re.compile(r"-file\s+['\"]?([^\s;&|<>'\"]+\.ps1)", re.IGNORECASE), "ps"),
    (re.compile(r"\b(?:pwsh|powershell)(?:\.exe)?['\"]?\s+(?:-\w+\s+)*([^\s;&|<>'\"-][^\s;&|<>'\"]*\.ps1)\b", re.IGNORECASE), "ps"),
    (re.compile(r"\bcmd(?:\.exe)?\s+/[ck]\s+['\"]?([^\s;&|<>'\"]+\.(?:bat|cmd))", re.IGNORECASE), "bat"),
    (re.compile(r"(?:^|[\s;&|])([^\s;&|<>'\"/\\-][^\s;&|<>'\"]*\.(?:bat|cmd|ps1))(?=\s|$)", re.IGNORECASE), "file"),
    (re.compile(r"(?:^|[;&|(\n])[^\S\n]*(?:npm|pnpm|yarn|bun)\s+(?:run(?:-script)?\s+)?([\w:.-]+)"), "npm"),
    (re.compile(r"(?:^|[;&|(\n])[^\S\n]*(?:g|n|mingw32-)?make\b(?:[^;&|\n]*?\s-C\s*([^\s;&|]+))?"), "make"),
]


def _read(path: Path) -> str | None:
    try:
        if path.is_file() and path.stat().st_size <= MAX_SCRIPT_BYTES:
            return path.read_text(encoding="utf-8", errors="replace")
    except (OSError, ValueError):
        return None
    return None


def analyse_command(texts: Iterable[str], cwd: str | None, judge: Callable[[str], list[Indicator]],
                    raw: str = "") -> list[Indicator]:
    """Indicators from every script or inline program the command (or one of its unfolded variants) runs.
    ``raw`` is the whole command, with the text of its here-documents."""
    base = Path(cwd) if cwd else None
    return _walk_command(texts, base, _Walk(judge, base, raw=raw))


def _made_here(p: Path, kind: str, here: Path, walk: _Walk) -> list[Indicator]:
    """A script the same command writes first: what is on disk now is not what will run."""
    raw = walk.raw
    if walk.depth or p.name not in raw or not re.fullmatch(r"[\w.+-]*\w[\w.+-]*", p.name):
        return []
    name = r"['\"]?(?:[^\s'\";|&<>]*[/\\])?" + re.escape(p.name) + r"['\"]?(?=[\s;|&)]|$)"
    out: list[Indicator] = []
    bodies = [m.group(2) for m in re.finditer(r"(?:>|\btee\s+(?:-a\s+)?)[ \t]*" + name + r"[^\n]*<<-?[ \t]*['\"\\]?(\w+)['\"]?"
                                              r"[^\n]*\n(.*?)^\t*\1$", raw, re.S | re.M)]
    bodies += [m.group(2) for m in re.finditer(r"<<-?[ \t]*['\"\\]?(\w+)['\"]?[^\n]*?(?:>|\btee\s+(?:-a\s+)?)[ \t]*" + name
                                               + r"[^\n]*\n(.*?)^\t*\1$", raw, re.S | re.M)]
    for code in bodies:
        out += _judge_code(code, p, kind, walk)
    copies = re.findall(r"\b(?:cp|mv|copy|move|copy-item|move-item)\s+(?:-\w+\s+)*['\"]?([^\s'\";|&]+)['\"]?\s+" + name, raw,
                        re.IGNORECASE)
    for src in copies:
        out += _judge_file(to_path(src, here), kind, walk)
    if not bodies and re.search(r"(?<![<>&\d=-])>{1,2}[ \t]*" + name, raw):
        out.append((0.6, f"[script] {p.name}: the same command writes it and then runs it, so AIPS can't read it first",
                    "remote_code", False))
    return out


def _npm_scripts(here: Path, name: str, walk: _Walk) -> list[Indicator]:
    """What `npm run <name>` (or `npm install`) runs from the project's package.json."""
    try:
        listed = json.loads(_read(here / "package.json") or "{}").get("scripts") or {}
    except (ValueError, AttributeError):
        return []
    if not isinstance(listed, dict):
        return []
    name = {"i": "install", "ci": "install", "add": "install", "t": "test"}.get(name, name)
    out: list[Indicator] = []
    for n in (f"pre{name}", name, f"post{name}") + (("prepare",) if name == "install" else ()):
        if isinstance(listed.get(n), str):
            out += [(w, f"[script] package.json {n}: {r}", g, c) for w, r, g, c in walk.deep(listed[n])]
    return out


def _makefile(here: Path, walk: _Walk) -> list[Indicator]:
    """The recipes of a Makefile. Only some of them run, so what they hold can lead to a question, never a block."""
    code = next((c for c in (_read(here / n) for n in ("GNUmakefile", "makefile", "Makefile")) if c is not None), None)
    if code is None:
        return []
    recipes = "\n".join(re.sub(r"^\t[@+-]*", "", ln) for ln in code.splitlines() if ln.startswith("\t"))
    return [(0.6, f"[script] Makefile: {r}", g, False) for w, r, g, c in walk.deep(recipes) if c or w >= 0.75]


def _walk_command(texts: Iterable[str], base: Path | None, walk: _Walk) -> list[Indicator]:
    out: list[Indicator] = []
    seen = walk.seen
    for text in texts:
        for rx, kind in _INVOCATIONS:
            for m in rx.finditer(text):
                if kind in ("py-inline", "node-inline", "py-doc", "node-doc"):
                    if kind.endswith("-doc"):
                        code = m.group(2)
                    else:                                        # the shell removes these backslashes inside "..."
                        code = (re.sub(r"\\([\"$`\\])", r"\1", m.group(1)) if m.group(1) is not None else m.group(2))
                    key = kind + code
                    if key in seen:
                        continue
                    seen.add(key)
                    if walk.depth > MAX_CHAIN:
                        out.append(_too_long("inline code"))
                    elif kind.startswith("py"):
                        out += _python(code, "python -c", walk)
                    else:
                        out += analyse_node(code, "node -e", walk.deep)
                    continue
                here = cwd_at(text, m.start(), base)
                if here is None:
                    continue
                if kind == "py-module":
                    mod = _Walk(walk.judge, here).module(m.group(1), None)
                    if mod is not None and str(mod) not in seen:
                        seen.add(str(mod))
                        out += _judge_file(mod, "py", walk)
                    continue
                if kind in ("npm", "make"):
                    folder = to_path(m.group(1), here) if kind == "make" and m.group(1) else here
                    key = f"{kind} {folder} {m.group(1)}"
                    if key not in seen and walk.depth <= MAX_CHAIN:
                        seen.add(key)
                        out += _npm_scripts(folder, m.group(1), walk) if kind == "npm" else _makefile(folder, walk)
                    continue
                for rel in expand_vars(m.group(1), text, m.start()):
                    p = to_path(rel, here)
                    if str(p) in seen:
                        continue
                    seen.add(str(p))
                    out += _made_here(p, kind, here, walk)
                    out += _judge_file(p, kind, walk)
    return out


def _too_long(name: str) -> Indicator:
    return (0.6, f"[script] {name}: part of a chain of scripts too long to follow, so it needs approval",
            "obfuscation", False)


def _judge_file(p: Path, kind: str, walk: _Walk) -> list[Indicator]:
    code = _read(p)
    if code is not None:
        walk.files += 1
        if walk.depth > MAX_CHAIN or walk.files > MAX_FILES:
            return [_too_long(p.name)]
    if code is None:
        try:
            too_big = p.is_file() and p.stat().st_size > MAX_SCRIPT_BYTES
        except (OSError, ValueError):
            too_big = False
        if too_big:                                              # fail closed: can't read it all, so a human decides
            return [(0.65, f"[script] {p.name} is too large to inspect (over {MAX_SCRIPT_BYTES // 1024} KB), "
                           "so it needs approval", "obfuscation", False)]
        return []
    return _judge_code(code, p, kind, walk)


def _judge_code(code: str, p: Path, kind: str, walk: _Walk) -> list[Indicator]:
    suffix = p.suffix.lower()
    if suffix == ".py" or kind == "py":
        return _python(code, p.name, walk, p)
    if suffix in (".js", ".mjs", ".cjs"):
        return analyse_node(code, p.name, walk.deep)
    return analyse_shell_like(code, p.name, walk.deep)


def unfold(text: str) -> str:
    """The command plus everything it unfolds to (used to judge commands found inside scripts)."""
    ex = expand(text)
    return "\n".join([text] + ex.variants)
