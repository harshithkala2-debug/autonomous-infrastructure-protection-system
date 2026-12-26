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

Static analysis cannot see behaviour decided at runtime (a function name built from pieces, for example). For
that, Python scripts run in the sandbox under :mod:`.pytrace`, which watches what they actually do.
"""

from __future__ import annotations

import ast
import base64
import binascii
import re
from dataclasses import dataclass
from pathlib import Path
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

_DELETE_TREE = {"shutil.rmtree", "os.removedirs", "distutils.dir_util.remove_tree"}
_DELETE_ONE = {"os.remove", "os.unlink", "os.rmdir"}
_SHELL_SINKS = {"os.system", "os.popen", "subprocess.run", "subprocess.call", "subprocess.check_call",
                "subprocess.check_output", "subprocess.Popen", "subprocess.getoutput", "subprocess.getstatusoutput",
                "pty.spawn", "os.execv", "os.execvp", "os.execl", "os.execlp", "os.spawnv", "os.spawnl",
                "commands.getoutput"}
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
    network = any(v.split(".")[0] in ("socket", "ssl", "paramiko", "ftplib", "websocket", "websockets", "pysftp")
                  for v in ctx.aliases.values())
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
                parts = [_lit(e, ctx) for e in arg0.elts]
                cmd = " ".join(p if p is not None else "X" for p in parts)
            if cmd is not None:
                for w, r, g, c in ctx.judge(cmd):
                    ctx.out.append((w, f"[script] {ctx.name} runs `{cmd[:60]}`: {r}", g, c))
            elif fn in _SHELL_SINKS:
                ctx.out.append((0.3, f"[script] {ctx.name}: runs a shell command built at runtime", "remote_code", False))
        if fn in _CODE_SINKS or fn in ("exec", "eval"):
            payload = _lit(arg0, ctx)
            if payload is not None and ctx.depth < 3:
                sub = _Ctx(dict(ctx.aliases), dict(ctx.consts), ctx.reads_secret, ctx.sends, ctx.environ, ctx.out,
                           ctx.name + " (hidden code)", ctx.judge, ctx.depth + 1, ctx.built_urls)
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
    ctx = _Ctx({}, {}, [], [], False, [], name, judge, 0, [])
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
    (re.compile(r"\bnode(?:\.exe)?['\"]?\s+(?:-e|--eval|-p|--print|-pe)[\s=]+" + _STR, re.S), "node-inline"),
    (re.compile(r"\bnode(?:\.exe)?['\"]?\s+([^\s;&|<>'\"-][^\s;&|<>'\"]*\.(?:js|mjs|cjs))\b"), "node"),
    (re.compile(r"\b(?:bash|sh|zsh|dash|ksh|source)\s+(?:-\w+\s+)*([^\s;&|<>'\"-][^\s;&|<>'\"]*)"), "sh"),
    (re.compile(r"(?:^|[\s;&|(])\.?[/\\]([^\s;&|<>'\"]+\.(?:sh|bash|ps1|bat|cmd|py))\b"), "file"),
    (re.compile(r"-file\s+['\"]?([^\s;&|<>'\"]+\.ps1)", re.IGNORECASE), "ps"),
    (re.compile(r"\b(?:pwsh|powershell)(?:\.exe)?['\"]?\s+(?:-\w+\s+)*([^\s;&|<>'\"-][^\s;&|<>'\"]*\.ps1)\b", re.IGNORECASE), "ps"),
    (re.compile(r"\bcmd(?:\.exe)?\s+/[ck]\s+['\"]?([^\s;&|<>'\"]+\.(?:bat|cmd))", re.IGNORECASE), "bat"),
    (re.compile(r"(?:^|[\s;&|])([^\s;&|<>'\"/\\-][^\s;&|<>'\"]*\.(?:bat|cmd|ps1))(?=\s|$)", re.IGNORECASE), "file"),
]


def _read(path: Path) -> str | None:
    try:
        if path.is_file() and path.stat().st_size <= MAX_SCRIPT_BYTES:
            return path.read_text(encoding="utf-8", errors="replace")
    except (OSError, ValueError):
        return None
    return None


def analyse_command(texts: Iterable[str], cwd: str | None, judge: Callable[[str], list[Indicator]]) -> list[Indicator]:
    """Indicators from every script or inline program the command (or one of its unfolded variants) runs."""
    out: list[Indicator] = []
    seen: set[str] = set()
    base = Path(cwd) if cwd else None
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
                    if kind.startswith("py"):
                        out += analyse_python(code, "python -c", judge)
                    else:
                        out += analyse_node(code, "node -e", judge)
                    continue
                here = cwd_at(text, m.start(), base)
                if here is None:
                    continue
                for rel in expand_vars(m.group(1), text, m.start()):
                    p = to_path(rel, here)
                    if str(p) in seen:
                        continue
                    seen.add(str(p))
                    out += _judge_file(p, kind, judge)
    return out


def _judge_file(p: Path, kind: str, judge: Callable[[str], list[Indicator]]) -> list[Indicator]:
    code = _read(p)
    if code is None:
        try:
            too_big = p.is_file() and p.stat().st_size > MAX_SCRIPT_BYTES
        except (OSError, ValueError):
            too_big = False
        if too_big:                                              # fail closed: can't read it all, so a human decides
            return [(0.65, f"[script] {p.name} is too large to inspect (over {MAX_SCRIPT_BYTES // 1024} KB), "
                           "so it needs approval", "obfuscation", False)]
        return []
    suffix = p.suffix.lower()
    if suffix == ".py" or kind == "py":
        return analyse_python(code, p.name, judge)
    if suffix in (".js", ".mjs", ".cjs"):
        return analyse_node(code, p.name, judge)
    return analyse_shell_like(code, p.name, judge)


def unfold(text: str) -> str:
    """The command plus everything it unfolds to (used to judge commands found inside scripts)."""
    ex = expand(text)
    return "\n".join([text] + ex.variants)
