"""Unfold an obfuscated shell command into the commands it really runs.

Text rules see only what a command *says*. An agent (or an attacker steering it) can hide ``rm -rf ~`` behind
quoting (``r''m``), variables (``X=rm; $X -rf ~``), ``${IFS}``, brace expansion, base64 / hex / reversed
strings, PowerShell ``-EncodedCommand`` and string concatenation, ``eval`` / ``bash -c`` / ``$(...)``. This module
produces the *variants* a shell would actually see after those steps, recursively (depth 3), so the harm rules
judge the real command. It never executes anything.

``expand(cmd)`` returns a :class:`Expansion`: the variant texts, the techniques found, and whether decoded
content is handed to an interpreter (``| sh``, ``eval``, ``iex``, ``-enc`` ...).
"""

from __future__ import annotations

import base64
import binascii
import re
import shlex
from dataclasses import dataclass, field
from functools import lru_cache

MAX_VARIANTS = 48
MAX_LEN = 20_000
MAX_PIECES = 8

_SEP = re.compile(r"(\|\||&&|;|\||\n|&(?!&))")
_ASSIGN_SH = re.compile(r"(?:^|[;&|\n(\s]\s*|\bexport\s+|\blocal\s+|\bdeclare\s+(?:-\w+\s+)?)"
                        r"([A-Za-z_]\w*)=(\"[^\"]*\"|'[^']*'|[^\s;&|]*)")
_ASSIGN_CMD = re.compile(r"\bset\s+\"?([A-Za-z_]\w*)=([^\"&|\n]*)\"?", re.IGNORECASE)
_ASSIGN_PS = re.compile(r"\$(?:env:)?([A-Za-z_]\w*)\s*=\s*(\"[^\"]*\"|'[^']*')")
_B64 = re.compile(r"(?<![A-Za-z0-9+/=])([A-Za-z0-9+/]{8,}={0,2})(?![A-Za-z0-9+/=])")
_HEXSTR = re.compile(r"(?<![0-9a-fA-F])((?:[0-9a-fA-F]{2}){4,})(?![0-9a-fA-F])")
_PS_ENC = re.compile(r"-(?:e|ec|en|enc|enco|encod|encode|encoded|encodedc\w*)\s+([A-Za-z0-9+/=]{8,})", re.IGNORECASE)
_PS_CONCAT = re.compile(r"(?:'[^'\n]*'|\"[^\"\n]*\")(?:\s*\+\s*(?:'[^'\n]*'|\"[^\"\n]*\"))+")
_PS_CHARS = re.compile(r"(?:\[char\]\s*\d{2,3}\s*\+?\s*){2,}", re.IGNORECASE)
_SUBST = re.compile(r"\$\(\s*(?:echo|printf)\s+(?:-[a-z]+\s+)?(['\"]?)([^)]*?)\1\s*\)|`\s*(?:echo|printf)\s+"
                    r"(?:-[a-z]+\s+)?(['\"]?)([^`]*?)\3\s*`")
_SUBSHELL = re.compile(r"\$\(([^()]*)\)|`([^`]*)`")
_WRAPPERS = re.compile(r"\b(?:eval|exec)\s+|\b(?:bash|sh|zsh|dash|ksh)\s+(?:-\w+\s+)*-c\s+|\bcmd(?:\.exe)?\s+/[ck]\s+|"
                       r"\b(?:powershell|pwsh)(?:\.exe)?\s+(?:-\w+\s+)*-(?:c|command)\s+|\biex\s+|"
                       r"\binvoke-expression\s+|&\s*(?=\()", re.IGNORECASE)
# PowerShell ways to build a program's name and run it: & ('ai'+'ps'), '{0}{1}' -f 'a','b', -join ('a','b')
_PS_LIST = r"((?:'[^'\n]*'|\"[^\"\n]*\")(?:\s*,\s*(?:'[^'\n]*'|\"[^\"\n]*\"))*)"
_PS_CALL = re.compile(r"(?:&|(?<![\w)\]])\.)\s*\(\s*(?:(?:get-command|gcm)\s+)?['\"]?([\w./\\:~-]+)['\"]?\s*\)",
                      re.IGNORECASE)
_PS_FORMAT = re.compile(r"(?:'([^'\n]*\{\d\}[^'\n]*)'|\"([^\"\n]*\{\d\}[^\"\n]*)\")\s*-f\s*" + _PS_LIST, re.IGNORECASE)
_PS_JOIN = re.compile(r"-join\s*\(\s*" + _PS_LIST + r"\s*\)", re.IGNORECASE)
_PS_QUOTED = re.compile(r"'([^'\n]*)'|\"([^\"\n]*)\"")
_VAR = re.compile(r"\$\{([A-Za-z_]\w*)\}|\$([A-Za-z_]\w*)")
_BRACE = re.compile(r"(?<![\w$])\{([^{}\s,]+(?:,[^{}\s,]+)+)\}")
_ANSI_C = re.compile(r"\$'((?:[^'\\]|\\.)*)'")
_ESC = re.compile(r"\\x([0-9a-fA-F]{2})|\\([0-7]{3})|\\u([0-9a-fA-F]{4})")
_SINK = re.compile(r"\|\s*(?:sudo\s+)?(?:sh|bash|zsh|dash|ksh|pwsh|powershell|iex|python3?|perl|ruby|node|cmd)\b|"
                   r"\beval\b|\b(?:bash|sh|zsh|dash)\s+-c\b|\biex\b|\binvoke-expression\b|-(?:e|enc|encodedcommand)\s|"
                   r"&&\s*\S+\.(?:cmd|bat|ps1|sh)\b|\bexec\s*\(", re.IGNORECASE)
_DECODE_HINT = re.compile(r"base64|b64decode|frombase64string|certutil|xxd|\brev\b|\\x[0-9a-f]{2}|-enc|\[char\]",
                          re.IGNORECASE)


@dataclass
class Expansion:
    variants: list[str] = field(default_factory=list)      # texts other than the original command
    techniques: set[str] = field(default_factory=set)
    executes_decoded: bool = False
    truncated: bool = False                                # the command was too long to unfold all of it

    def text(self) -> str:
        return "\n".join(self.variants)


def _printable(s: str) -> bool:
    if not s or len(s) < 3:
        return False
    ok = sum(c.isprintable() or c in "\n\r\t" for c in s)
    return ok / len(s) > 0.92 and any(c.isalpha() for c in s)


def _try_b64(tok: str) -> str | None:
    try:
        raw = base64.b64decode(tok + "=" * (-len(tok) % 4), validate=True)
    except (binascii.Error, ValueError):
        return None
    for enc in ("utf-8", "utf-16-le"):
        try:
            s = raw.decode(enc)
        except UnicodeDecodeError:
            continue
        if _printable(s):
            return s
    return None


def _unescape(s: str) -> str:
    def rep(m: re.Match[str]) -> str:
        if m.group(1):
            return chr(int(m.group(1), 16))
        if m.group(2):
            return chr(int(m.group(2), 8))
        return chr(int(m.group(3), 16))
    return _ESC.sub(rep, s)


def _shell_words(text: str) -> str:
    """What a POSIX shell's quote removal leaves: 'r''m' -> rm, "r"m -> rm, r\\m -> rm."""
    out = []
    for part in _SEP.split(text):
        if _SEP.fullmatch(part or "x"):
            out.append(f" {part} ")
            continue
        try:
            out.append(" ".join(shlex.split(part, posix=True)))
        except ValueError:
            out.append(part)
    return "".join(out).strip()


def _variables(text: str, first: bool = False) -> dict[str, str]:
    """Variables assigned in the text; the last value of each (or the first one)."""
    env: dict[str, str] = {}
    for rx in (_ASSIGN_SH, _ASSIGN_PS):
        for m in rx.finditer(text):
            v = m.group(2)
            if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"":
                v = v[1:-1]
            if not (first and m.group(1) in env):
                env[m.group(1)] = v
    for m in _ASSIGN_CMD.finditer(text):
        if not (first and m.group(1) in env):
            env[m.group(1)] = m.group(2).strip()
    return env


def expand_vars(word: str, text: str, pos: int) -> list[str]:
    """What a word may be once the variables assigned before ``pos`` are filled in: one result per value a variable was
    given. A variable whose value isn't plain text (``$(...)``, another unknown) is left as it is."""
    out = [word]
    for _ in range(3):
        names = {m.group(1) or m.group(2) for w in out for m in _VAR.finditer(w)}
        if not names:
            break
        values: dict[str, list[str]] = {}
        for rx in (_ASSIGN_SH, _ASSIGN_PS):
            for m in rx.finditer(text, 0, pos):
                if m.group(1) in names:
                    v = m.group(2)
                    v = v[1:-1] if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"" else v
                    if "$(" not in v and "`" not in v and v not in values.setdefault(m.group(1), []):
                        values[m.group(1)].append(v)
                    elif "$(" in v or "`" in v:
                        values.setdefault(m.group(1), []).append("$" + m.group(1))
        grown: list[str] = []
        for w in out:
            todo = [w]
            for name, vals in values.items():
                rx = re.compile(r"\$\{" + name + r"\}|\$" + name + r"\b")
                todo = [rx.sub(lambda _m, v=v: v, t) if rx.search(t) else t for t in todo for v in vals]
            grown += todo
        grown = list(dict.fromkeys(grown))[:16]
        if grown == out:
            break
        out = grown
    return out


def _substitute(text: str, env: dict[str, str]) -> str:
    for _ in range(3):
        before = text
        for k, v in env.items():
            text = re.sub(r"\$\{" + re.escape(k) + r"\}|\$(?:env:)?" + re.escape(k) + r"\b|%" + re.escape(k) + "%",
                          lambda _m, v=v: v, text, flags=re.IGNORECASE)
        if text == before:
            break
    return text


def _quoted(text: str) -> list[str]:
    return [a or b for a, b in _PS_QUOTED.findall(text)]


def _format(template: str, values: list[str]) -> str:
    return re.sub(r"\{(\d+)\}", lambda m: values[int(m.group(1))] if int(m.group(1)) < len(values) else "", template)


def _one_step(text: str, ex: Expansion) -> list[str]:
    """All single-step rewrites of ``text``."""
    out: list[str] = []

    def add(s: str, tech: str) -> None:
        s = s.strip()
        if s and s != text and len(s) <= MAX_LEN:
            out.append(s)
            ex.techniques.add(tech)

    t = text.replace("${IFS}", " ").replace("$IFS", " ")
    if t != text:
        add(t, "ifs")
    if _ANSI_C.search(text):
        add(_ANSI_C.sub(lambda m: _unescape(m.group(1)), text), "ansi-c")
    if _ESC.search(text):
        add(_unescape(text), "escapes")
    words = _shell_words(text)
    if words != text and words.replace(" ", "") != text.replace(" ", ""):
        add(words, "quoting")
    elif words != text and ("'" in text or '"' in text or "\\" in text):
        add(words, "quoting")
    if _BRACE.search(text):
        add(_BRACE.sub(lambda m: " ".join(m.group(1).split(",")), text), "brace")
    env = _variables(text)
    if env:
        add(_substitute(text, env), "variables")
        early = _variables(text, first=True)
        if early != env:                                   # `D=~; rm -rf $D; D=build` used the first value
            add(_substitute(text, early), "variables")
    if _SUBST.search(text):
        add(_SUBST.sub(lambda m: (m.group(2) if m.group(2) is not None else m.group(4)) or "", text), "subshell")
    for m in _SUBSHELL.finditer(text):
        add(m.group(1) or m.group(2) or "", "subshell")
    if _WRAPPERS.search(text):
        add(_WRAPPERS.sub(" ", text), "eval")
    for m in _PS_ENC.finditer(text):
        dec = _try_b64(m.group(1))
        if dec:
            add(dec, "powershell-encoded")
            ex.executes_decoded = True
    if _PS_CONCAT.search(text):
        add(_PS_CONCAT.sub(lambda m: "".join(a or b for a, b in re.findall(r"'([^']*)'|\"([^\"]*)\"", m.group(0))),
                           text), "string-concat")
        add(_PS_CONCAT.sub(lambda m: "'" + "".join(_quoted(m.group(0))) + "'", text), "string-concat")
    if _PS_FORMAT.search(text):
        add(_PS_FORMAT.sub(lambda m: "'" + _format(m.group(1) or m.group(2), _quoted(m.group(3))) + "'", text),
            "string-format")
    if _PS_JOIN.search(text):
        add(_PS_JOIN.sub(lambda m: "'" + "".join(_quoted(m.group(1))) + "'", text), "string-join")
    if _PS_CALL.search(text):
        add(_PS_CALL.sub(lambda m: "& " + m.group(1), text), "call-operator")
    if _PS_CHARS.search(text):
        add(_PS_CHARS.sub(lambda m: "".join(chr(int(n)) for n in re.findall(r"\d{2,3}", m.group(0))), text), "char-codes")
    decoded_any = False
    for m in _B64.finditer(text):
        dec = _try_b64(m.group(1))
        if dec and dec != m.group(1):
            add(dec, "base64")
            decoded_any = True
    if re.search(r"xxd\s+-r|unhexlify|fromhex|\\x", text, re.IGNORECASE):
        for m in _HEXSTR.finditer(text):
            try:
                dec = bytes.fromhex(m.group(1)).decode("utf-8")
            except (ValueError, UnicodeDecodeError):
                continue
            if _printable(dec):
                add(dec, "hex")
                decoded_any = True
    if re.search(r"\|\s*rev\b", text):
        for lit in re.findall(r"(?:echo|printf)\s+(?:-[a-z]+\s+)?['\"]([^'\"]+)['\"]", text):
            add(lit[::-1], "reverse")
            decoded_any = True
    if (decoded_any or "escapes" in ex.techniques or "ansi-c" in ex.techniques) and _SINK.search(text):
        ex.executes_decoded = True
    return out


@lru_cache(maxsize=16)                                     # the same text is judged and then searched for scripts
def expand(command: str, depth: int = 3) -> Expansion:
    """Everything the command unfolds to. The result is shared: read it, don't change it."""
    ex = Expansion()
    if not command:
        return ex
    if len(command) > MAX_LEN:
        # padding must not switch the unfolding off: read it in overlapping pieces, and say so if there are too many
        step = MAX_LEN - 2_000
        starts = range(0, len(command), step)
        ex.truncated = len(starts) > MAX_PIECES
        found: dict[str, None] = {}
        for i in list(starts)[:MAX_PIECES]:
            part = expand(command[i:i + MAX_LEN], depth)
            found.update(dict.fromkeys(part.variants))
            ex.techniques |= part.techniques
            ex.executes_decoded |= part.executes_decoded
        ex.variants = list(found)
        return ex
    seen = {command: None}                                 # a dict keeps the order, so results are repeatable
    frontier = [command]
    for _ in range(depth):
        nxt: list[str] = []
        for t in frontier:
            for v in _one_step(t, ex):
                if v not in seen and len(seen) <= MAX_VARIANTS:
                    seen[v] = None
                    nxt.append(v)
        if not nxt:
            break
        frontier = nxt
    ex.variants = [v for v in seen if v != command]
    if ex.variants and _SINK.search(command) and _DECODE_HINT.search(command):
        ex.executes_decoded = True
    return ex
