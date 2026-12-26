"""Small, quote-aware helpers for reading shell commands. Nothing here runs anything.

The guard needs four facts that plain regular expressions get wrong:

* which **words** a command has, without its redirections and comments (``cp a b 2>/dev/null`` copies to ``b``);
* which files it **redirects** into (``1>``, ``&>``, ``>|``, quoted names with spaces);
* which **folder** a command runs in after ``cd`` (``cd ~ && rm -rf Documents``);
* which text is only **data**: a commit message or a note that mentions ``rm -rf ~`` does not delete anything.

Each helper errs on the strict side: when it cannot tell, it says so and the guard asks a human.
"""

from __future__ import annotations

import os
import re
from pathlib import Path

MAX_STEPS = 40
_NULLS = {"/dev/null", "nul", "$null", "/dev/stdout", "/dev/stderr", "/dev/tty"}


# ------------------------------------------------------------------------------------------------ words
def _scan_word(s: str, i: int) -> tuple[str, int]:
    """The shell word starting at ``i`` (quotes removed) and the position after it."""
    out: list[str] = []
    n = len(s)
    while i < n:
        c = s[i]
        if c == "'":
            j = s.find("'", i + 1)
            if j < 0:
                out.append(s[i + 1:])
                return "".join(out), n
            out.append(s[i + 1:j])
            i = j + 1
        elif c == '"':
            i += 1
            while i < n and s[i] != '"':
                if s[i] == "\\" and i + 1 < n and s[i + 1] in '"$`\\' and not (os.name == "nt" and s[i + 1] == "\\"):
                    i += 1
                out.append(s[i])
                i += 1
            i += 1
        elif c == "\\" and i + 1 < n and (os.name != "nt" or s[i + 1] in " '\"$&;|<>()*?"):
            out.append(s[i + 1])                       # on Windows a backslash is normally part of a path
            i += 2
        elif c.isspace() or c in "<>;&|":
            break
        else:
            out.append(c)
            i += 1
    return "".join(out), i


def _redirect_at(s: str, i: int) -> tuple[str | None, int] | None:
    """If a redirection operator starts at ``i``: (file it writes, or None; position after it). Otherwise None."""
    m = re.compile(r"(?:\d+|&)?(>>|>\||>&|>)|\d*(<<<|<<-?|<&|<>|<)").match(s, i)
    if not m:
        return None
    j = m.end()
    if m.group(1) == ">&" or (m.group(2) == "<&"):
        d = re.compile(r"(?:\d+-?|-)(?=[\s;&|)<>]|$)").match(s, j)
        if d:                                          # 2>&1, >&2, 2>&-: no file involved
            return None, d.end()
    while j < len(s) and s[j] in " \t":
        j += 1
    if j < len(s) and s[j] == "(":                     # >(process substitution): the inner command is judged itself
        return None, j + 1
    word, j = _scan_word(s, j)
    writes = m.group(1) is not None or m.group(2) == "<>"
    return (word if writes and word and word.lower() not in _NULLS else None), j


def words(s: str) -> list[str]:
    """The words of one simple command, without redirections and trailing comment."""
    out: list[str] = []
    i, n = 0, len(s)
    while i < n:
        c = s[i]
        if c.isspace():
            i += 1
            continue
        if c == "#" and (i == 0 or s[i - 1].isspace()):
            break
        r = _redirect_at(s, i)
        if r is not None:
            i = max(r[1], i + 1)
            continue
        if c in ";&|":
            i += 1
            continue
        w, j = _scan_word(s, i)
        while w.endswith(")") and w.count(")") > w.count("("):    # the end of `( ... )` or `$( ... )` around the command
            w = w[:-1]
        if w.endswith("`") and w.count("`") % 2:
            w = w[:-1]
        if w:
            out.append(w)
        i = max(j, i + 1)
    return out


def redirects(text: str) -> list[tuple[int, str]]:
    """(position, file) for every unquoted output redirection in a command line."""
    out: list[tuple[int, str]] = []
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if c == "'":
            j = text.find("'", i + 1)
            i = n if j < 0 else j + 1
        elif c == '"':
            i += 1
            while i < n and text[i] != '"':
                i += 2 if text[i] == "\\" else 1
            i += 1
        elif c == "\\":
            i += 2 if i + 1 < n and text[i + 1] in " '\"<>" else 1
        elif c == "#" and (i == 0 or text[i - 1].isspace()):
            j = text.find("\n", i)
            i = n if j < 0 else j
        elif c in "=-" and text[i + 1:i + 2] == ">":   # `=>` and `->` are not redirections
            i += 2
        elif c in "<>" or c == "&" and text[i + 1:i + 2] == ">" or c.isdigit() and (i == 0 or not text[i - 1].isalnum()):
            r = _redirect_at(text, i)
            if r is None:
                i += 1
                continue
            if r[0]:
                out.append((i, r[0]))
            i = max(r[1], i + 1)
        else:
            i += 1
    return out


# ------------------------------------------------------------------------------------------------ paths
_HOME = re.compile(r"^(?:~(?=$|[/\\])|\$\{?HOME\}?(?![\w}])|\$env:(?:userprofile|home)\b|%(?:userprofile|home)%|"
                   r"\$\{?USERPROFILE\}?(?![\w}]))", re.IGNORECASE)
_DRIVE = re.compile(r"^/([a-zA-Z])(?=/|$)")


def to_path(word: str, cwd: Path | None) -> Path:
    """A word as a path: home folder, environment variables, Git Bash drives (``/c/x``), relative to ``cwd``."""
    w = word.strip().strip("'\"")
    m = _HOME.match(w)
    if m:
        w = str(Path.home()) + w[m.end():]
    w = os.path.expandvars(os.path.expanduser(w))
    if os.name == "nt":
        w = _DRIVE.sub(lambda d: d.group(1) + ":" + ("/" if d.end() == len(w) else ""), w)
    p = Path(w)
    if not p.is_absolute() and cwd is not None:
        p = cwd / p
    return p


# ------------------------------------------------------------------------------------------------ cd
_CD = re.compile(r"(?:^|(?<=[;&|(\n{])|(?<=\bthen)|(?<=\bdo))[ \t]*(cd|chdir|pushd|popd|set-location|push-location|"
                 r"pop-location|sl)(?=[\s;&|)]|$)([^;&|\n)]*)", re.IGNORECASE)


def cwd_at(text: str, pos: int, cwd: Path | None) -> Path | None:
    """The folder a command at ``pos`` runs in, following the ``cd`` commands before it.

    A ``cd`` to something that cannot be worked out (``cd "$X"``, ``cd -``) gives a path that still holds the
    unknown part, so whoever uses it sees that it is unresolved.
    """
    cur = cwd
    stack: list[Path | None] = []
    moves = 0
    for m in _CD.finditer(text, 0, pos):
        moves += 1
        if moves > MAX_STEPS:                          # nobody writes this by hand: treat the folder as unknown
            return (cwd or Path(".")) / "$OLDPWD"
        if _left_subshell(text, m.start(1), pos):      # (cd x && ...) no longer applies after the bracket closes
            continue
        verb = m.group(1).lower()
        if verb in ("popd", "pop-location"):
            cur = stack.pop() if stack else (cwd / "$OLDPWD" if cwd else None)
            continue
        args = [w for w in words(m.group(2)) if w not in ("--", "-L", "-P", "-Path", "-LiteralPath")
                and w.lower() != "/d"]
        if verb in ("pushd", "push-location"):
            stack.append(cur)
        if not args:
            cur = Path.home()
        elif args[0] == "-":
            cur = (cur or Path(".")) / "$OLDPWD"
        else:
            cur = to_path(args[0], cur)
    return cur


def _left_subshell(text: str, start: int, end: int) -> bool:
    if ")" not in text[start:end]:
        return False
    depth = 0
    for c in text[start:end]:
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth < 0:
                return True
    return False


# ------------------------------------------------------------------------------------------------ data, not commands
_HEREDOC = re.compile(r"<<(-?)[ \t]*(?:'(\w+)'|\"(\w+)\"|\\(\w+))([^\n]*)\n")
_RUNS_TEXT = re.compile(r"\b(?:eval|exec|iex|invoke-expression|source|xargs|parallel)\b|\b(?:bash|sh|zsh|dash|ksh|cmd|"
                        r"powershell|pwsh)(?:\.exe)?\s+(?:[-/]\w+\s+)*[-/](?:\w*c|command|k)\b", re.IGNORECASE)
_INTERPRETER = re.compile(r"\b(?:bash|sh|zsh|dash|ksh|python[\d.]*|py|node|deno|bun|perl|ruby|php|pwsh|powershell|cmd|"
                          r"source|eval|exec|iex|xargs|chmod|make|npm|npx|crontab|at|docker)\b|(?:^|[\s;&|(])\.{0,2}/\S|"
                          r"(?:^|[;&|\n])\s*\.\s", re.IGNORECASE)
_MESSAGE_CMD = r"(?:git(?:\s+-C\s+[^\s;&|]+)?\s+(?:commit|tag|notes\s+add)|gh\s+(?:pr|issue|release)\s+\w+)\b"
_SAFE_LINE = re.compile(r"(?:^|[;&|\n])\s*(" + _MESSAGE_CMD + r"|(?:git\s+grep|grep|egrep|fgrep|rg|ag)\b)")
_MSG_OPT = re.compile(r"(?:(?<=\s)-[a-zA-Z]*[mtbnF]|(?<=\s)--(?:message|title|body|notes))(?:\s+|=|(?=['\"]))$")


def _quote_state(text: str, end: int) -> str:
    """'' when position ``end`` is outside quotes, otherwise the open quote character."""
    q, i = "", 0
    while i < end:
        c = text[i]
        if q == "'":
            if c == "'":
                q = ""
        elif c == "\\" and (os.name != "nt" or text[i + 1:i + 2] in ("'", '"', "\\")):
            i += 1
        elif q == '"':
            if c == '"':
                q = ""
        elif c in "'\"":
            q = c
        i += 1
    return q


def _body_is_data(prefix: str, after: str) -> bool | str:
    """Is a quoted here-document only text? ``prefix`` is the command before ``<<`` on its line, ``after`` what
    follows. Returns "file" when it is written to a file (data unless the same command goes on to run files)."""
    if "|" in after or "(" in after:
        return False
    seg = re.split(r"&&|\|\||;", prefix)[-1].strip()
    if "|" in seg:
        return False
    if re.fullmatch(_MESSAGE_CMD + r"[^`]*", seg):
        inner = seg.rfind("$(")
        return inner < 0 or bool(re.fullmatch(r"\$\(\s*cat\s*", seg[inner:]))
    if re.fullmatch(r"(?:cat|tee)\b[^`$(]*", seg):
        return "file"
    return False


def commands_only(text: str) -> str:
    """The command with text that is certainly only data removed: quoted here-documents fed to ``git commit``,
    ``gh`` or written to a file with ``cat``/``tee``, quoted commit messages, and quoted ``grep`` patterns.

    A script written this way and run by the same command stays visible, and nothing is removed when the command
    evaluates text (``eval``, ``bash -c``, ``xargs``). Secret scanning always uses the full text.
    """
    if len(text) > 200_000 or text.count("<<") > MAX_STEPS or (
            "<<" not in text and "git" not in text and "gh" not in text and "grep" not in text and "rg" not in text
            and "ag" not in text):
        return text
    skeleton = re.sub(r"(<<-?[ \t]*['\"\\](\w+)['\"]?[^\n]*\n)(?:.*?\n)?(?=\t*\2$)", r"\1", text, flags=re.S | re.M)
    if _RUNS_TEXT.search(_strip_quoted(skeleton)):
        return text
    out, pos, files = "", 0, []
    while True:
        m = _HEREDOC.search(text, pos)
        if not m:
            break
        delim = m.group(2) or m.group(3) or m.group(4)
        end = re.compile((r"^\t*" if m.group(1) else "^") + re.escape(delim) + r"$", re.M).search(text, m.end())
        before = out + text[pos:m.start()]
        line = before[before.rfind("\n") + 1:]
        kind = _body_is_data(line, m.group(5)) if end else False
        # the quotes of `git commit -m "$(cat <<'EOF'` are open here on purpose; any other open quote is suspicious
        state = _quote_state(before, len(before))
        if state and not (state == '"' and re.search(r"\"\$\(\s*cat\s*$", before)
                          and not _quote_state(before, before.rfind('"$('))):
            kind = False
        if not kind or end is None:
            out = before + text[m.start():m.end()]
            pos = m.end()
            continue
        out = before + text[m.start():m.end()]
        if kind == "file":
            files.append((len(out), text[m.end():end.start()]))
        out += text[end.start():end.end()]
        pos = end.end()
    out += text[pos:]
    if files and (_INTERPRETER.search(re.sub(r">>?\s*[^\s;&|]+", " ", out)) or "|" in out):   # the written file may be run right here: judge its text too
        out += "\n" + "\n".join(body for _, body in files)
    return _strip_messages(out)


def _strip_quoted(text: str) -> str:
    return re.sub(r"'[^']*'|\"(?:\\.|[^\"\\$`])*\"", "''", text)


def _strip_messages(text: str) -> str:
    out, pos = [], 0
    for n, m in enumerate(_SAFE_LINE.finditer(text)):
        if n >= MAX_STEPS:
            break
        if m.start(1) < pos or _quote_state(text, m.start(1)):
            continue
        pattern_seen = False
        grep = "grep" in m.group(1) or m.group(1) in ("rg", "ag")
        i = m.end(1)
        while i < len(text) and text[i] not in ";&|\n":
            c = text[i]
            if c not in "'\"":
                i += 1
                continue
            j = i + 1
            while j < len(text) and text[j] != c:
                j += 2 if c == '"' and text[j] == "\\" else 1
            body = text[i + 1:j]
            inert = j < len(text) and (c == "'" or not re.search(r"[$`]", body))
            if inert and (" " in body.strip() and not pattern_seen if grep
                          else _MSG_OPT.search(text, max(0, i - 40), i)):
                pattern_seen = True                    # only the pattern: the other arguments are files it reads
                out.append(text[pos:i] + c + c)
                pos = j + 1
            i = j + 1
    out.append(text[pos:])
    return "".join(out)
