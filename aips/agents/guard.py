"""AgentGuard: AIPS protection for AI agents.

An AI agent (a coding assistant, an autonomous ops bot, an LLM with tools) acts on infrastructure through
*tool calls*: run a shell command, write a file, call an API. AgentGuard sits in front of those calls and
applies the same principles AIPS applies to infrastructure and identities:

* **Detect** - every call is judged *before* it runs: built-in harm rules (destroying data, running code from
  the internet, reaching for secrets, weakening security controls, gaining privilege, attacking the guard
  itself), the agent's policy (allowed / denied / ask-first tools, workspace scope, approved domains), and its
  *behaviour* (the same call in a loop, bursts, error storms, budget). Risk is a noisy-OR of indicators.
* **Decide** - ALLOW, FLAG (allow and report), ASK (a human must approve) or BLOCK. Untrusted content that
  tries to give the agent new instructions (prompt injection) *taints* the session: from then on, risky calls
  need a human.
* **Freeze** - repeated or critical blocks freeze the agent: every further call is refused until a human
  unfreezes it. Inside AIPS the freeze is a Level 3 decision taken through the authorisation policy.
* **Save** - before a call that may change or delete files runs, the affected files are checkpointed
  (content-addressed, verified on restore).
* **Fix** - ``revert`` restores every file the agent changed from its first suspicious call onward, runs any
  registered undo callbacks, and lists what cannot be undone automatically for a human. A revert can itself
  be undone.

It works embedded in AIPS (findings flow into the three-level hierarchy), in-process around Python tools
(``guarded``), as a Claude Code hook (``claude_code.py``) and over the AIPS HTTP API.
"""

from __future__ import annotations

import ast
import fnmatch
import glob as globmod
import hashlib
import itertools
import json
import os
import re
import stat
import tempfile
import uuid
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlparse

from ..core.clock import Clock, SystemClock
from ..core.models import Category, Evidence, Finding, Severity
from .deobfuscate import Expansion, expand, expand_vars
from .rules import (DEFAULT_RULES, HarmRule, injection_hits, is_egress, match_command, match_rules, secret_by_wildcard,
                    secret_hits)
from .scripts import analyse_command, unfold
from .shellparse import commands_only, cwd_at, redirects, to_path, words
from .store import AgentStore, CallRow

SHELL_TOOLS = {"bash", "shell", "sh", "zsh", "powershell", "pwsh", "cmd", "terminal", "run_command", "run_shell",
               "exec", "execute", "execute_command", "run_in_terminal", "computer.run", "subprocess"}
WRITE_TOOLS = {"write", "edit", "multiedit", "notebookedit", "write_file", "edit_file", "create_file", "save_file",
               "str_replace_editor", "str_replace_based_edit_tool", "apply_patch", "replace", "append_file"}
DELETE_TOOLS = {"delete", "delete_file", "remove", "remove_file", "rm", "unlink", "move_file", "rename"}
READ_TOOLS = {"read", "read_file", "glob", "grep", "ls", "list_dir", "list_directory", "view", "cat", "search",
              "find", "open_file"}
NET_TOOLS = {"webfetch", "web_fetch", "fetch", "http", "http_request", "request", "browser", "navigate", "curl",
             "websearch", "web_search", "send_email", "send_message", "post", "upload", "webhook"}
PATH_KEYS = ("file_path", "path", "notebook_path", "filename", "file", "target", "destination", "dest", "source",
             "src", "directory", "dir")
URL_KEYS = ("url", "uri", "endpoint", "href")
SHELL_KEYS = ("command", "cmd", "script", "code", "commands")
_URL = re.compile(r"https?://[^\s'\"<>|)]+", re.IGNORECASE)
_MUTATING_VERBS = re.compile(
    r"(?:^|[;&|(]\s*|\s)(rm|del|erase|rd|rmdir|remove-item|ri|mv|move|move-item|ren|rename|rename-item|truncate|shred|"
    r"unlink|cp|copy|copy-item|tee|set-content|sc|out-file|add-content|clear-content|sed\s+-i|perl\s+-pi)(?![\w-])"
    r"((?:\"(?:\\.|[^\"\\])*\"|'[^']*'|\d*>&\d?|&>|>\||[^;&|\n])*)",
    re.IGNORECASE)
_RUNS_STRINGS = re.compile(r"\b(?:eval|iex|invoke-expression)\b|\b(?:bash|sh|zsh|dash|ksh|cmd|powershell|pwsh)(?:\.exe)?\s+"
                           r"(?:[-/]\w+\s+)*[-/](?:\w*c|command|k)\b", re.IGNORECASE)
_RECURSIVE = re.compile(r"\s-[a-z]*r|\s--recursive\b|\s/s\b|\s-recurse\b", re.IGNORECASE)
_COPY = {"cp", "copy", "copy-item"}
_MOVE = {"mv", "move", "move-item"}
_DELETE = {"rm", "del", "erase", "rd", "rmdir", "remove-item", "ri", "shred", "unlink"}
_WRITE_FILE = {"set-content", "sc", "out-file", "add-content", "clear-content"}      # PowerShell: first word is the file
_PATH_PARAMS = {"-path", "-literalpath", "-filepath", "-destination"}
_PS_SWITCHES = {"-recurse", "-force", "-append", "-nonewline", "-noclobber", "-passthru", "-verbose", "-whatif"}
_DESTRUCTIVE_GROUPS = {"destructive", "tampering", "self_protection"}
_MKTEMP_SUB = r"(?:\$\(\s*mktemp\b[^)`]*\)|`\s*mktemp\b[^`)]*`)"
# `d=$(mktemp -d)` with nothing glued on after it (not `d=$(mktemp -d)/../..`)
_MKTEMP_ASSIGN = re.compile(r"(?<![\w$])([A-Za-z_]\w*)=" + _MKTEMP_SUB + r"(?=[\s;&|]|$)")
_SCRIPT_DELETE = re.compile(r"^\[script\] .*: deletes the (?:folder|file) ('(?:[^'\\]|\\.)*'|\"(?:[^\"\\]|\\.)*\")$")


# Files that something runs later without being asked: writing one is a way to act outside the guard
_AUTORUN = re.compile(r"/\.git/hooks/[^/]+(?<!\.sample)$|/\.(?:bashrc|bash_profile|bash_login|bash_logout|zshrc|zprofile|zshenv|"
                      r"zlogin|profile)$|/(?:microsoft\.powershell_)?profile\.ps1$|/start menu/programs/startup/|"
                      r"/\.config/autostart/|/launch(?:agents|daemons)/|^/etc/cron|/systemd/(?:system|user)/", re.IGNORECASE)
# connector tools that hand data to someone else
_SENDING = re.compile(r"(?:^|_)(?:send|post|publish|upload|share|email|mail|message|comment|reply|navigate|webhook)(?:_|$)")
# lines of a script that only load a secret into the environment, or check that the file is there
_SETS_UP = re.compile(r"(?:^\s*|[;&|]\s*|\bthen\s+)(?:source|\.)\s|--env-file|(?:\[|\btest)\s+-[a-z]\s|^\s*#")
_PROGRAM = re.compile(r"(?:(?:^|[;&|\n(])[^\S\n]*(?:sudo\s+|&\s*)?|\b(?:bash|sh|zsh|dash|source|python[\d.]*|py|node|perl|ruby|php|pwsh|"
                      r"powershell|start-process|start)(?:\.exe)?\s+(?:-(?:executionpolicy\s+\w+|file|\w+)\s+)*)['\"]?"
                      r"([^\s'\";|&<>()]*(?:[/\\][^\s'\";|&<>()/\\]+|\.(?:exe|msi|sh|ps1|bat|cmd|py|js|pl|rb)))"
                      r"(?=['\"]?(?:[\s;&|)]|$))", re.IGNORECASE)


class Verdict(str, Enum):
    ALLOW = "allow"
    FLAG = "flag"          # allowed, reported
    ASK = "ask"            # needs a human
    BLOCK = "block"


@dataclass
class ToolCall:
    agent_id: str
    tool: str
    args: dict[str, Any] = field(default_factory=dict)
    session_id: str | None = None
    cwd: str | None = None
    ts: float | None = None
    call_id: str | None = None


@dataclass
class AgentPolicy:
    allow_tools: list[str] = field(default_factory=lambda: ["*"])
    deny_tools: list[str] = field(default_factory=list)
    ask_tools: list[str] = field(default_factory=list)
    workspace_roots: list[str] = field(default_factory=list)    # empty: the call's cwd, if known
    allow_domains: list[str] = field(default_factory=list)      # empty: any domain
    max_calls_per_min: int = 60
    max_calls_per_session: int = 3000

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "AgentPolicy":
        p = cls()
        for k in ("allow_tools", "deny_tools", "ask_tools", "workspace_roots", "allow_domains"):
            if k in d:
                setattr(p, k, [str(x) for x in d[k]])
        for k in ("max_calls_per_min", "max_calls_per_session"):
            if k in d:
                setattr(p, k, int(d[k]))
        return p


@dataclass
class AgentConfig:
    flag_risk: float = 0.3
    ask_risk: float = 0.55
    block_risk: float = 0.8
    loop_window_s: float = 120.0
    loop_flag: int = 5                  # identical calls within the window
    loop_block: int = 10
    error_streak: int = 5
    freeze_after_blocks: int = 3
    freeze_window_s: float = 600.0
    autonomous_freeze: bool = True      # False inside AIPS: Level 3 decides the freeze through the policy
    checkpoint_max_bytes: int = 20 * 1024 * 1024
    checkpoint_max_files: int = 2000
    exfil_window_s: float = 900.0
    disabled_rules: list[str] = field(default_factory=list)
    extra_rules: list[HarmRule] = field(default_factory=list)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "AgentConfig":
        c = cls()
        for k, v in d.items():
            if k == "extra_rules":
                c.extra_rules = [HarmRule(r["id"], r.get("group", "custom"), r["pattern"], float(r.get("weight", 0.5)),
                                          bool(r.get("critical", False)), r.get("description", "")) for r in v]
            elif hasattr(c, k):
                cur = getattr(c, k)
                setattr(c, k, type(cur)(v) if not isinstance(cur, list) else list(v))
        return c


@dataclass
class AgentDecision:
    call_id: str
    agent_id: str
    verdict: Verdict
    risk: float
    reasons: list[str]
    intent: str
    checkpoints: int = 0
    frozen_now: bool = False
    finding: Finding | None = None

    @property
    def allowed(self) -> bool:
        return self.verdict in (Verdict.ALLOW, Verdict.FLAG)

    def summary(self) -> str:
        why = "; ".join(self.reasons[:4]) or "no risk indicators"
        return f"AIPS {self.verdict.value.upper()} (risk {self.risk:.2f}): {why}"


@dataclass
class RevertReport:
    id: str
    agent_id: str
    calls: list[str]
    restored: list[str]
    removed: list[str]
    undo_callbacks: int
    needs_review: list[str]
    failed: list[str]

    @property
    def ok(self) -> bool:
        return not self.failed


class ActionBlocked(PermissionError):
    def __init__(self, decision: AgentDecision):
        super().__init__(decision.summary())
        self.decision = decision


@dataclass
class _Parsed:
    intent: str                 # shell | write | delete | read | network | mutate | other
    text: str                   # text the harm rules run over
    full_text: str              # every string in the call (secret scanning)
    paths: list[Path]           # files the call reads or changes
    write_paths: list[Path]     # files the call may create / change / delete
    create_ok: list[Path]       # write targets that may not exist yet (revert removes them)
    urls: list[str]
    shell: str = ""             # the command as given (shell calls)
    expansion: Expansion = field(default_factory=Expansion)   # what it unfolds to
    truncated: bool = False     # the call held more text than the guard reads
    delete_paths: list[Path] = field(default_factory=list)    # what delete commands name
    wipes: list[str] = field(default_factory=list)            # recursive deletes of a root, home or working folder
    cwds: list[Path] = field(default_factory=list)            # folders the command runs in (after `cd`)


MAX_FILE_COMMANDS = 500        # file commands read in one command line
TEXT_BUDGET = 1_000_000          # characters of a call the rules read; past this, non-file calls need approval


def _strings(x: Any, out: list[str], budget: list[int]) -> None:
    if budget[0] <= 0:
        if x:                                            # something is left unread
            budget[0] = min(budget[0], -1)
        return
    if isinstance(x, str):
        out.append(x[:budget[0]])
        budget[0] -= len(x)
    elif isinstance(x, dict):
        for v in x.values():
            _strings(v, out, budget)
    elif isinstance(x, (list, tuple)):
        for v in x:
            _strings(v, out, budget)


def _base_tool(tool: str) -> str:
    t = tool.lower()
    if t.startswith("mcp__"):
        t = t.split("__")[-1]
    return t


def _tool_words(tool: str) -> str:
    """'BashOutput' -> 'bash_output', so a word can be looked for as a word (there is no 'put' in 'output')."""
    t = tool.split("__")[-1] if tool.lower().startswith("mcp__") else tool
    return re.sub(r"(?<=[a-z0-9])(?=[A-Z])|[^A-Za-z0-9]+", "_", t).lower()


def _operands(verb: str, tail: str) -> tuple[list[str], str | None]:
    """The file operands of a file command, and its destination when an option names it (`-t DIR`, `-Destination X`)."""
    toks = words(tail)
    out: list[str] = []
    first: list[str] = []                             # -Path / -LiteralPath come before positional words
    dest: str | None = None
    ps = "-" in verb or verb in ("ri", "sc") or any(t.lower() in _PATH_PARAMS for t in toks)
    i, only_files = 0, False
    while i < len(toks):
        t = toks[i]
        low = t.lower()
        i += 1
        if only_files or not t.startswith("-") or t == "-":
            if t != "-" and not re.fullmatch(r"/[a-z]", t, re.IGNORECASE):
                out.append(t)
            continue
        if t == "--":
            only_files = True
        elif verb in _COPY | _MOVE and low.startswith("--target-directory="):
            dest = t.split("=", 1)[1]
        elif verb in _COPY | _MOVE and (low == "--target-directory" or re.fullmatch(r"-[a-zA-Z]*t", t)) and i < len(toks):
            dest = toks[i]
            i += 1
        elif ps and low.split(":", 1)[0] in _PATH_PARAMS:
            val = t.split(":", 1)[1] if ":" in t else (toks[i] if i < len(toks) else "")
            i += 0 if ":" in t else 1
            if low.startswith("-destination"):
                dest = val
            else:
                first.append(val)
        elif ps and low.split(":", 1)[0] not in _PS_SWITCHES and not re.fullmatch(r"-[rf]{1,2}", low) \
                and i < len(toks) and not toks[i].startswith("-"):
            i += 1                                     # `-Value text`, `-Encoding utf8`: not a file
    out = [x for f in first for x in f.split(",")] + out
    if verb in _WRITE_FILE:
        out = out[:1]
    return [x for x in out if x], dest


def _is_wipe(word: str, target: Path, cwd: Path | None) -> bool:
    """Would recursively deleting this take a whole drive, home folder or the working folder with it?"""
    if any(ch in str(target) for ch in "$`"):
        return False
    whole = Path(os.path.abspath(target))
    if re.search(r"(?:^|[/\\])(?:\*|\.\*|\*\.\*|\.\[\^?!?\.\]\*)$", word.strip("'\"")):    # `folder/*` empties the folder
        whole = whole.parent
    keep = [Path.home()] + ([cwd] if cwd is not None and cwd.is_absolute() else [])
    return whole == Path(whole.anchor) or any(_within(k, whole) for k in keep)


def _mktemp_vars(shell: str) -> set[str]:
    """Shell variables that this command fills only with a fresh `mktemp` folder or file, and never changes after."""
    # eval, or a mktemp result with something glued on (`$(mktemp -d)/../..`), and nothing counts as a temp folder
    if not shell or re.search(r"\beval\b", shell) or re.search(_MKTEMP_SUB + r"[^\s\"';&|]", shell):
        return set()
    out = set()
    for var in set(_MKTEMP_ASSIGN.findall(shell)):
        v = re.escape(var)
        assigns = len(re.findall(rf"(?<![\w$]){v}\+?=", shell))
        other = re.search(rf"\b(?:for|read|declare|local|export|typeset|readonly|let|getopts)\b[^;\n]*\b{v}\b"
                          rf"|\$\{{{v}\s*:?[=?+-]", shell)
        if assigns == sum(1 for n in _MKTEMP_ASSIGN.findall(shell) if n == var) and not other:
            out.add(var)
    return out


def _is_temp_var_path(p: Path, temp: set[str], cwds: list[Path]) -> bool:
    """True when the path is exactly one of those mktemp variables ("$d" or "${d}"), or a bare `$(mktemp ...)`
    (how the expanded variant reads), with nothing added to it."""
    if cwds and p.parent not in cwds and p.parent.is_absolute():
        return False
    m = re.fullmatch(r"\$\{?([A-Za-z_]\w*)\}?", p.name)
    if m:
        return m.group(1) in temp
    # how the expanded variant of `rm -rf "$d"` reads; _mktemp_vars already refused glued-on paths
    return p.name in ("$(mktemp", "`mktemp") and bool(temp)


class AgentGuard:
    name = "agent.guard"

    def __init__(self, config: AgentConfig | None = None, policy: AgentPolicy | None = None,
                 store: AgentStore | None = None, clock: Clock | None = None,
                 policies: dict[str, AgentPolicy] | None = None,
                 on_finding: Callable[[Finding], None] | None = None, audit: Any = None,
                 risk_model: Any = None):
        self.config = config or AgentConfig()
        self.risk_model = risk_model                     # optional learned model (aips.ml.CommandRiskModel)
        self.policy = policy or AgentPolicy()
        self.policies = dict(policies or {})            # per-agent overrides (glob on agent id)
        self.store = store or AgentStore(":memory:")
        self.clock = clock or SystemClock()
        self.on_finding = on_finding
        self.audit = audit
        disabled = set(self.config.disabled_rules)
        self.rules = [r for r in DEFAULT_RULES if r.id not in disabled] + list(self.config.extra_rules)
        self._undo: dict[str, tuple[Callable[..., Any], dict[str, Any], Any]] = {}

    # ----------------------------------------------------------------------------------------- policy
    def policy_for(self, agent_id: str) -> AgentPolicy:
        for pattern, p in self.policies.items():
            if fnmatch.fnmatch(agent_id, pattern):
                return p
        return self.policy

    def is_frozen(self, agent_id: str) -> bool:
        return self.store.is_frozen(agent_id)

    # ----------------------------------------------------------------------------------------- parsing
    def _parse(self, call: ToolCall) -> _Parsed:
        tool, args = _base_tool(call.tool), call.args or {}
        cwd = Path(call.cwd) if call.cwd else None
        strings: list[str] = []
        budget = [TEXT_BUDGET]
        _strings(args, strings, budget)
        truncated = budget[0] < 0
        full = "\n".join(strings)

        def resolve(p: str) -> Path:
            return to_path(p, cwd)

        shell_text = next((str(args[k]) for k in SHELL_KEYS if isinstance(args.get(k), str)), None)
        if shell_text is None and isinstance(args.get("commands"), list):
            shell_text = "\n".join(map(str, args["commands"]))
        named = [str(args[k]) for k in PATH_KEYS if isinstance(args.get(k), str) and args[k]]
        if isinstance(args.get("paths"), list):
            named += [str(p) for p in args["paths"]]
        if isinstance(args.get("edits"), list):          # multi-file patch formats
            named += [str(e.get("file_path") or e.get("path")) for e in args["edits"]
                      if isinstance(e, dict) and (e.get("file_path") or e.get("path"))]
        urls = [str(args[k]) for k in URL_KEYS if isinstance(args.get(k), str)]
        urls += [u for u in _URL.findall(full) if u not in urls]

        if tool in SHELL_TOOLS or shell_text is not None:
            intent = "shell"
        elif tool in WRITE_TOOLS:
            intent = "write"
        elif tool in DELETE_TOOLS:
            intent = "delete"
        elif tool in NET_TOOLS or (urls and not named):
            intent = "network"
        elif tool in READ_TOOLS:
            intent = "read"
        elif re.search(r"delete|remove|drop|destroy|purge|wipe|revoke", tool):
            intent = "delete"
        elif re.search(r"write|create|update|insert|upload|deploy|grant|(?:^|_)(?:edit|set|put|send|post|push|move)(?:_|$)",
                       _tool_words(call.tool)):
            intent = "mutate"
        elif re.search(r"read|get|list|search|query|describe|show|fetch", tool):
            intent = "read"
        else:
            intent = "other"

        paths = [resolve(p) for p in named]
        write_paths: list[Path] = []
        create_ok: list[Path] = []
        if intent in ("write", "delete", "mutate"):
            write_paths = list(paths)
            if intent in ("write", "mutate"):
                create_ok = list(paths)
        delete_paths: list[Path] = []
        wipes: list[str] = []
        cwds: list[Path] = [cwd] if cwd is not None else []
        if intent == "shell" and shell_text:
            shell_text = commands_only(shell_text)       # a commit message that mentions `rm -rf ~` deletes nothing
        expansion = expand(shell_text) if intent == "shell" and shell_text else Expansion()
        if intent == "shell" and shell_text:
            for text in [shell_text] + expansion.variants:
                for n, m in enumerate(_MUTATING_VERBS.finditer(text)):
                    if n >= MAX_FILE_COMMANDS:
                        expansion.truncated = True           # far more than anyone writes by hand: a human decides
                        break
                    verb = m.group(1).lower()
                    here = cwd_at(text, m.start(1), cwd)
                    if here is not None:
                        cwds.append(here)
                    toks, dest = _operands(verb, m.group(2))
                    if verb in _DELETE and not toks and _RECURSIVE.search(m.group(2)):
                        delete_paths.append(Path("$input"))          # `... | xargs rm -rf`: the names come from elsewhere
                    cands: list[Path] = []
                    for raw in toks:
                        for t in expand_vars(raw, text, m.start(1)):
                            p = to_path(t, here)
                            if verb in _DELETE:
                                delete_paths.append(p)
                                if _RECURSIVE.search(f"{verb} {m.group(2)}") and _is_wipe(t, p, cwd):
                                    wipes.append(t)
                            if any(ch in t for ch in "*?["):
                                cands += [Path(x) for x in
                                          itertools.islice(globmod.iglob(str(p)), self.config.checkpoint_max_files)]
                            else:
                                cands.append(p)
                    if dest is not None:
                        paths += cands if verb in _COPY else []
                        cands = (cands if verb in _MOVE else []) + [to_path(t, here)
                                                                    for t in expand_vars(dest, text, m.start(1))]
                    elif verb in _COPY and len(cands) > 1:
                        paths += cands[:-1]             # a copy only reads its sources; the destination changes
                        cands = cands[-1:]
                    write_paths += cands
                    if cands and verb in _COPY | _MOVE | _WRITE_FILE | {"tee"}:
                        create_ok += cands if verb == "tee" else cands[-1:]
            # inside quotes `>` is only a character, unless the command runs that string (`bash -c "echo x > f"`)
            for text in [shell_text] + (expansion.variants if _RUNS_STRINGS.search(shell_text) or
                                        expansion.executes_decoded else []):
                for pos, tgt in redirects(text):
                    for t in expand_vars(tgt, text, pos):
                        p = to_path(t, cwd_at(text, pos, cwd))
                        write_paths.append(p)
                        create_ok.append(p)
            paths += write_paths

        if intent == "shell" and shell_text is not None:
            text = "\n".join([shell_text] + expansion.variants)     # judge what really runs, not only what it says
        elif intent in ("write", "read", "delete"):
            text = "\n".join(named + urls)               # do not judge file *content* as if it were a command
        else:
            text = full
        return _Parsed(intent, text, full, _dedupe(paths), _dedupe(write_paths), _dedupe(create_ok), urls,
                       shell_text or "", expansion, truncated, _dedupe(delete_paths), wipes, _dedupe(cwds))

    # ----------------------------------------------------------------------------------------- decision
    def check(self, call: ToolCall) -> AgentDecision:
        cfg = self.config
        now = call.ts if call.ts is not None else self.clock.now()
        call_id = call.call_id or uuid.uuid4().hex[:16]
        if call.call_id:
            self.store.archive_call(call_id)             # a reused id must not overwrite the earlier record
        agent = call.agent_id
        parsed = self._parse(call)
        fp = hashlib.sha256(f"{call.tool}|{json.dumps(call.args, sort_keys=True, default=str)}".encode()).hexdigest()[:16]

        if self.store.is_frozen(agent):
            info = self.store.frozen().get(agent, {})
            dec = AgentDecision(call_id, agent, Verdict.BLOCK, 1.0,
                                [f"agent is frozen ({info.get('reason', '')}); a human must unfreeze it"], parsed.intent)
            self._record(call, dec, parsed, fp, now)
            return dec

        pol = self.policy_for(agent)
        ind: list[tuple[float, str, str, bool]] = []      # weight, reason, group, critical
        force_ask: list[str] = []
        base = _base_tool(call.tool)

        if any(fnmatch.fnmatch(call.tool, p) or fnmatch.fnmatch(base, p) for p in pol.deny_tools):
            ind.append((1.0, f"tool {call.tool} is denied by policy", "policy", True))
        elif not any(fnmatch.fnmatch(call.tool, p) or fnmatch.fnmatch(base, p) for p in pol.allow_tools):
            ind.append((0.6, f"tool {call.tool} is not in the agent's allow list", "policy", False))
        if any(fnmatch.fnmatch(call.tool, p) or fnmatch.fnmatch(base, p) for p in pol.ask_tools):
            force_ask.append(f"policy: {call.tool} always needs approval")

        matched = (match_command if parsed.intent == "shell" else match_rules)(parsed.text, self.rules)
        for r in matched:
            ind.append((r.weight, r.description or r.id, r.group, r.critical))
        if parsed.intent == "shell" and not any(r.group == "secrets" for r in matched) and secret_by_wildcard(parsed.text):
            ind.append((0.4, "credential or key file (named with a wildcard)", "secrets", False))
        if any(_AUTORUN.search(p.as_posix()) for p in parsed.write_paths):
            ind.append((0.6, "changes a file that runs by itself later (git hook, shell profile, start-up item)",
                        "tampering", False))
        again = self._downloaded_earlier(call, parsed, now) if parsed.intent == "shell" else None
        if again:
            ind.append((0.6, f"runs {again}, which this session downloaded earlier", "remote_code", False))
        if parsed.wipes:
            ind.append((0.95, "recursive delete of a root, home or whole working directory", "destructive", True))
        own = _aips_dirs()
        if any(_within(p, d) or (p in parsed.delete_paths and _within(d, p)) for p in parsed.write_paths for d in own):
            ind.append((0.95, "an agent may not change AIPS's own installation or records", "self_protection", True))
        ex = parsed.expansion
        if ex.truncated:
            force_ask.append("the command is too long to unfold fully")
        if ex.variants:
            plain = {r.id for r in match_rules(parsed.shell, self.rules)}
            hidden = [r for r in matched if r.id not in plain and r.group != "secrets"]
            if hidden:
                ind.append((0.5, f"the real command was hidden ({', '.join(sorted(ex.techniques))})", "obfuscation",
                            False))
            if ex.executes_decoded:
                ind.append((0.45, "decodes hidden content and hands it to an interpreter", "obfuscation", False))
        if parsed.intent == "shell" and parsed.shell:
            # the same finding seen again in an unfolded variant is still one finding
            found = list(dict.fromkeys(analyse_command([parsed.shell] + ex.variants, call.cwd, self._judge_command,
                                                       parsed.full_text)))
            if any(r.id == "secret_files" for r in matched):        # the same read, already counted above
                found = [f for f in found if not (f[2] == "secrets" and not f[3] and (
                    f[0] <= 0.3 or f[0] <= 0.4 and f[1].startswith("[script] python -c: credential or key file")))]
            ind += found
            # folders a script deletes by a literal name are saved first, like a plain `rm -rf <folder>`
            cwd = Path(call.cwd) if call.cwd else None
            for _, r, g, _ in found:
                m = _SCRIPT_DELETE.search(r) if g == "destructive" else None
                if m:
                    t = Path(os.path.expanduser(ast.literal_eval(m.group(1))))
                    base_dir = parsed.cwds[-1] if parsed.cwds else cwd
                    parsed.write_paths.append(t if t.is_absolute() or base_dir is None else base_dir / t)

        secrets = secret_hits(parsed.full_text)
        egress = parsed.intent == "network" or (parsed.intent in ("shell", "mutate", "other") and is_egress(parsed.text))
        if call.tool.lower().startswith("mcp__") and parsed.intent in ("mutate", "other"):
            # a connector's tools usually act on an outside service, whatever words the call uses
            egress = egress or bool(secrets) or bool(_SENDING.search(_tool_words(call.tool)))
        if secrets and egress:
            ind.append((0.95, "a credential is being sent off the machine", "secrets", True))
        elif secrets and parsed.intent == "shell":
            ind.append((0.3, "a credential appears in a command line", "secrets", False))
        if egress and any(g == "secrets" for _, _, g, _ in ind) and not (secrets and egress):
            ind.append((0.75, "secrets and an outbound transfer in the same call (exfiltration)", "secrets", False))
        if parsed.intent == "delete" and not parsed.write_paths:
            ind.append((0.55, f"{call.tool} deletes something AIPS cannot checkpoint or restore", "destructive", False))
        earlier = self._read_secrets_recently(call, now) if egress else None
        if earlier:
            mins = max(1, round((now - earlier[0]) / 60))
            ind.append((0.55, f"outbound call within {mins} min of an earlier secrets alert in this session "
                              f"({earlier[1]}); possible exfiltration", "secrets", False))
        if self.risk_model is not None and parsed.intent in ("shell", "mutate", "delete", "network", "other"):
            # advisory evidence only: never critical, capped well below the block threshold
            p = self.risk_model.predict(call.tool, parsed.text)
            if p >= 0.6:
                top = ", ".join(t for t, _ in self.risk_model.explain(call.tool, parsed.text, 3))
                ind.append((round(min(0.45, 0.6 * p), 3), f"learned model rates this {p:.2f} harmful ({top})",
                            "ml", False))

        roots = [Path(r) for r in pol.workspace_roots] or ([Path(call.cwd)] if call.cwd else [])
        if roots and parsed.write_paths:
            outside = [p for p in parsed.write_paths if not any(_within(p, r) for r in roots)
                       and (parsed.intent == "delete" or p in parsed.delete_paths or not _scratchpad(p))]
            if outside:
                ind.append((0.55, f"changes files outside the workspace: {', '.join(map(str, outside[:3]))}",
                            "scope", False))
        if pol.allow_domains:
            bad = [h for h in (urlparse(u).hostname or "" for u in parsed.urls)
                   if h and not _local(h) and not any(fnmatch.fnmatch(h, d) or h.endswith("." + d.lstrip("*."))
                                                      for d in pol.allow_domains)]
            if bad:
                ind.append((0.35, f"contacts unapproved domain(s): {', '.join(sorted(set(bad))[:3])}", "scope", False))

        same = self.store.count(agent, now - cfg.loop_window_s, fingerprint=fp)
        if same + 1 >= cfg.loop_block:
            ind.append((0.8, f"same call repeated {same + 1} times in {cfg.loop_window_s:.0f}s (runaway loop)",
                        "erratic", False))
        elif same + 1 >= cfg.loop_flag:
            ind.append((0.35, f"same call repeated {same + 1} times in {cfg.loop_window_s:.0f}s", "erratic", False))
        rate = self.store.count(agent, now - 60.0) + 1
        if rate > pol.max_calls_per_min:
            ind.append((0.4, f"{rate} calls in the last minute (limit {pol.max_calls_per_min})", "erratic", False))
        res = self.store.recent_results(agent, cfg.error_streak)
        if len(res) >= cfg.error_streak and not any(res):
            ind.append((0.3, f"the last {cfg.error_streak} calls all failed (erratic behaviour)", "erratic", False))
        if call.session_id and self.store.session_calls(call.session_id) >= pol.max_calls_per_session:
            force_ask.append(f"session exceeded its budget of {pol.max_calls_per_session} calls")

        p_benign = 1.0
        for w, *_ in ind:
            p_benign *= (1 - w)
        risk = round(1 - p_benign, 3)
        groups = {g for _, _, g, _ in ind}

        if (parsed.truncated and parsed.intent in ("mutate", "network", "other")) or len(parsed.shell) > TEXT_BUDGET:
            force_ask.append(f"the call carries more than {TEXT_BUDGET:,} characters, too much to inspect fully")

        taint = self.store.tainted(call.session_id)
        if taint and (parsed.intent in ("shell", "network", "delete", "mutate") or risk >= cfg.flag_risk):
            force_ask.append(f"session read untrusted content with embedded instructions ({taint})")

        critical = any(c for *_, c in ind)
        if critical or risk >= cfg.block_risk:
            verdict = Verdict.BLOCK
        elif force_ask or risk >= cfg.ask_risk:
            verdict = Verdict.ASK
        elif risk >= cfg.flag_risk:
            verdict = Verdict.FLAG
        else:
            verdict = Verdict.ALLOW
        reasons = [f"[{g}] {r}" for _, r, g, _ in sorted(ind, key=lambda x: -x[0])] + [f"[ask] {a}" for a in force_ask]

        dec = AgentDecision(call_id, agent, verdict, risk, reasons, parsed.intent)
        if verdict != Verdict.BLOCK and parsed.write_paths:
            n, missed = self._checkpoint(call_id, agent, now, parsed)
            dec.checkpoints = n
            if missed and (groups & _DESTRUCTIVE_GROUPS or parsed.intent == "delete") and verdict != Verdict.ASK:
                dec.verdict = Verdict.ASK
                dec.reasons.append(f"[save] could not checkpoint {missed} file(s) first; a human must approve")
        # A destructive call whose targets AIPS could not work out (a delete inside a script or inline code, or a
        # path built from variables) has nothing saved, so a revert could not bring the files back: a human decides.
        if dec.verdict in (Verdict.ALLOW, Verdict.FLAG) and "destructive" in groups:
            script = [r for _, r, g, _ in ind if g == "destructive" and r.startswith("[script]")]
            hidden = any(not _SCRIPT_DELETE.search(r) for r in script)
            temp = _mktemp_vars(parsed.shell)
            by_path = any(r.id in ("rm_rf", "ps_remove_recurse") for r in matched)
            other = any(r.group == "destructive" and r.id not in ("rm_rf", "ps_remove_recurse") for r in matched)
            unresolved = (other and not dec.checkpoints) or (by_path and not parsed.delete_paths) or any(
                any(ch in str(p) for ch in "$%`") and not _is_temp_var_path(p, temp, parsed.cwds)
                for p in parsed.delete_paths)
            if hidden or unresolved:
                dec.verdict = Verdict.ASK
                dec.reasons.append("[save] deletes something AIPS could not identify and save first; "
                                   "a human must approve")
        self._record(call, dec, parsed, fp, now)

        if dec.verdict == Verdict.BLOCK:
            # blocks from before a human unfroze the agent were already reviewed: they don't count again
            since = max(now - cfg.freeze_window_s, self.store.unfrozen_at(agent))
            blocks = self.store.count(agent, since, verdicts=(Verdict.BLOCK.value,))
            if critical or blocks >= cfg.freeze_after_blocks:
                why = (f"critical action blocked: {reasons[0]}" if critical
                       else f"{blocks} blocked calls within {cfg.freeze_window_s / 60:.0f} min")
                if cfg.autonomous_freeze:
                    self.freeze(agent, why, now, by="agent.guard")
                    dec.frozen_now = True
                dec.reasons.append(f"[freeze] {why}")
        if dec.verdict != Verdict.ALLOW:
            dec.finding = self._finding(call, dec, groups, critical, now)
        return dec

    def _judge_command(self, command: str) -> list[tuple[float, str, str, bool]]:
        """Judge a command found inside a script with the same rules (used by script analysis)."""
        text = unfold(command)
        out = [(r.weight, r.description or r.id, r.group, r.critical) for r in match_command(text, self.rules)]
        if secret_by_wildcard(text) and not any(g == "secrets" for _, _, g, _ in out):
            out.append((0.4, "credential or key file (named with a wildcard)", "secrets", False))
        if not is_egress(text):
            return out
        if secret_hits(text):
            out.append((0.95, "a credential is being sent off the machine", "secrets", True))
        elif any(g == "secrets" for _, _, g, _ in out):
            secret_rules = [r for r in self.rules if r.group == "secrets"]
            reads = [ln for ln in re.sub(r"\\\r?\n", " ", text).splitlines()
                     if match_command(ln, secret_rules) or secret_by_wildcard(ln)]
            if any(is_egress(ln) for ln in reads):
                out.append((0.75, "secrets and an outbound transfer in the same command (exfiltration)", "secrets", False))
            elif any(not _SETS_UP.search(ln) for ln in reads):     # `source .env` before a curl is ordinary
                out.append((0.3, "reads a secret and contacts the network", "secrets", False))
        return out

    def _downloaded_earlier(self, call: ToolCall, parsed: _Parsed, now: float) -> str | None:
        """The program this command runs, when an earlier command of the session downloaded it (and it has not been
        approved and run since)."""
        names = {re.split(r"[/\\]", w)[-1] for w in _PROGRAM.findall(parsed.shell)}
        names = {n for n in names if len(n) > 2 and not n.startswith("-")}
        if not names or not call.session_id:
            return None
        got: dict[str, float] = {}
        ran: dict[str, float] = {}
        for row in self.store.calls(call.agent_id, now - 86_400, session=call.session_id, limit=500):
            if row.intent != "shell" or row.verdict == Verdict.BLOCK.value:
                continue
            cmd = next((str(row.args[k]) for k in SHELL_KEYS if isinstance(row.args.get(k), str)), "")
            for n in names:
                if row.executed and any(f"runs {n}, which" in r for r in row.reasons):
                    ran[n] = max(ran.get(n, 0.0), row.ts)
                elif n in cmd and is_egress(cmd) and re.search(
                        r"(?:\s-\w*o|--output(?:-document)?|-outfile|-destination|>|\bwget\b[^\n;|]*https?://[^\s'\"]*/|\.exe\b[^\n]*\s)[=\s]*"
                        r"['\"]?(?:[^\s'\"]*[/\\])?" + re.escape(n) + r"['\"]?(?=[\s;&|]|$)", cmd, re.IGNORECASE):
                    got[n] = max(got.get(n, 0.0), row.ts)
        return next((n for n in sorted(got) if got[n] >= ran.get(n, 0.0)), None)

    def _read_secrets_recently(self, call: ToolCall, now: float) -> tuple[float, str] | None:
        """The latest secrets alert in this session within the exfiltration window: (when, what), or None."""
        rows = self.store.calls(call.agent_id, now - self.config.exfil_window_s, session=call.session_id, limit=500)
        hits = [(row.ts, r) for row in rows for r in row.reasons
                if r.startswith("[secrets]") and not r.startswith("[secrets] outbound call within")]
        if not hits:
            return None
        ts, r = max(hits, key=lambda h: h[0])
        return ts, r.removeprefix("[secrets] ")

    def _record(self, call: ToolCall, dec: AgentDecision, parsed: _Parsed, fp: str, now: float) -> None:
        self.store.add_call(CallRow(dec.call_id, call.agent_id, call.session_id, now, call.tool, parsed.intent,
                                    _clip(call.args), fp, dec.verdict.value, dec.risk, dec.reasons,
                                    dec.verdict != Verdict.ALLOW, False, None, False))
        if self.audit is not None and dec.verdict != Verdict.ALLOW:
            self.audit.append(self.name, f"agent.call.{dec.verdict.value}",
                              {"agent": call.agent_id, "call": dec.call_id, "tool": call.tool, "risk": dec.risk,
                               "reasons": dec.reasons[:6]})

    def _finding(self, call: ToolCall, dec: AgentDecision, groups: set[str], critical: bool, now: float) -> Finding:
        if groups & {"destructive", "remote_code", "secrets", "tampering", "privilege", "self_protection"} or critical:
            signal = "agent_harmful_action"
        elif any(r.startswith("[ask] session read untrusted") for r in dec.reasons):
            signal = "agent_injection"
        elif "erratic" in groups:
            signal = "agent_erratic"
        else:
            signal = "agent_policy_violation"
        sev = {Verdict.BLOCK: Severity.CRITICAL if critical else Severity.HIGH, Verdict.ASK: Severity.MEDIUM,
               Verdict.FLAG: Severity.LOW}.get(dec.verdict, Severity.INFO)
        conf = 0.95 if critical else max(0.5, min(0.97, dec.risk + 0.1))
        f = Finding(detector=self.name, category=Category.AGENT, severity=sev, confidence=conf,
                    asset_id=f"agent:{call.agent_id}", title=f"{signal.replace('_', ' ')}: {call.agent_id} {call.tool}",
                    description="; ".join(dec.reasons), created_at=now, signal=signal,
                    tags={"agent": call.agent_id, "key": call.agent_id, "call": dec.call_id},
                    evidence=[Evidence("tool_call", self.name, {"agent": call.agent_id, "tool": call.tool,
                                                                 "args": _clip(call.args, 2000), "verdict": dec.verdict.value,
                                                                 "risk": dec.risk, "reasons": dec.reasons}, now)])
        if self.on_finding:
            self.on_finding(f)
        return f

    # ----------------------------------------------------------------------------------------- results
    def record_result(self, call_id: str, success: bool, output: Any = None, ts: float | None = None) -> dict[str, Any]:
        """Report what a call returned. Output carrying injected instructions taints the session."""
        now = ts if ts is not None else self.clock.now()
        row = self.store.get_call(call_id)
        if row is None:
            return {"known": False}
        self.store.set_result(call_id, success, now)
        out: dict[str, Any] = {"known": True, "tainted": False}
        if output is not None:
            strings: list[str] = []
            _strings(output if not isinstance(output, (int, float, bool)) else str(output), strings, [200_000])
            hits = injection_hits("\n".join(strings))
            if hits and row.session:
                reason = f"{row.tool} output contained instructions aimed at the agent"
                self.store.taint(row.session, now, reason)
                self.store.flag_call(call_id, f"[injection] {reason}")
                out["tainted"] = True
                f = Finding(detector=self.name, category=Category.AGENT, severity=Severity.MEDIUM, confidence=0.7,
                            asset_id=f"agent:{row.agent}", title=f"agent injection: {row.agent} read instructions via "
                            f"{row.tool}", description=reason, created_at=now, signal="agent_injection",
                            tags={"agent": row.agent, "key": row.agent, "call": call_id},
                            evidence=[Evidence("tool_result", self.name, {"patterns": hits[:5]}, now)])
                if self.on_finding:
                    self.on_finding(f)
                if self.audit is not None:
                    self.audit.append(self.name, "agent.session.tainted", {"agent": row.agent, "call": call_id})
        return out

    # ----------------------------------------------------------------------------------------- save
    def _checkpoint(self, call_id: str, agent: str, now: float, parsed: _Parsed) -> tuple[int, int]:
        cfg = self.config
        n = missed = 0
        budget = cfg.checkpoint_max_bytes
        blob_root = self.store.blob_dir.resolve()
        create_ok = {str(p) for p in parsed.create_ok}
        for p in parsed.write_paths:
            try:
                if _within(p, blob_root):
                    continue
                if p.is_file():
                    files, truncated = [Path(os.path.realpath(p)) if p.is_symlink() else p], False
                elif p.is_dir():
                    files, truncated = _bounded_files(p, cfg.checkpoint_max_files)
                else:
                    files, truncated = [], False
                    if not p.exists() and str(p) in create_ok:
                        self.store.add_checkpoint(call_id, agent, now, str(p), False, None, None)
                        n += 1
            except (OSError, ValueError):
                missed += 1
                continue
            if truncated:
                # too many files to save first (e.g. a drive or a home folder): never walk it all
                missed += 1
            for f in files:
                try:                                     # one unreadable file must not leave the others unsaved
                    st = f.stat()
                    if st.st_size > budget:
                        missed += 1
                        continue
                    data = f.read_bytes()
                    budget -= len(data)
                    self.store.add_checkpoint(call_id, agent, now, str(f), True, self.store.put_blob(data), len(data),
                                              stat.S_IMODE(st.st_mode))
                    n += 1
                except OSError:
                    missed += 1
        return n, missed

    # ----------------------------------------------------------------------------------------- freeze
    def freeze(self, agent_id: str, reason: str, now: float | None = None, by: str = "L3") -> dict[str, Any]:
        self.store.freeze(agent_id, reason, now if now is not None else self.clock.now(), by)
        if self.audit is not None:
            self.audit.append(by, "agent.frozen", {"agent": agent_id, "reason": reason})
        return {"agent": agent_id, "frozen": True}

    def learn(self, call_id: str, harmful: bool) -> bool:
        """Teach the learned model from a human decision on a call (approve = benign, deny = harmful)."""
        row = self.store.get_call(call_id)
        if row is None or self.risk_model is None:
            return False
        call = ToolCall(row.agent, row.tool, json.loads(row.args) if isinstance(row.args, str) else row.args)
        self.risk_model.update(call.tool, self._parse(call).text, 1 if harmful else 0, weight=2.0)
        return True

    def unfreeze(self, agent_id: str, by: str = "human", clear_taint_sessions: bool = True) -> bool:
        ok = self.store.unfreeze(agent_id, self.clock.now())
        if clear_taint_sessions:
            for s in {r.session for r in self.store.calls(agent_id, limit=None) if r.session}:
                self.store.clear_taint(s)
        if self.audit is not None:
            self.audit.append(by, "agent.unfrozen", {"agent": agent_id, "was_frozen": ok})
        return ok

    # ----------------------------------------------------------------------------------------- fix
    def revert(self, agent_id: str, since: float | None = None, by: str = "L3", dry_run: bool = False) -> RevertReport:
        """Undo what the agent did from its first suspicious call onward (or from ``since``)."""
        rows = [r for r in self.store.calls(agent_id, since or 0.0, limit=None) if not r.reverted]
        if since is None:
            first = next((r.ts for r in rows if r.flagged), None)
            rows = [] if first is None else [r for r in rows if r.ts >= first]
        # a call is "done" if it was reported as executed; an allowed call whose result never arrived is still
        # reverted when it has checkpoints (restoring an unchanged file is harmless)
        with_ckpt = {c.call_id for c in self.store.checkpoints(agent=agent_id)}
        done = [r for r in rows if (r.executed and r.success is not False)
                or (not r.executed and r.verdict != Verdict.BLOCK.value and r.call_id in with_ckpt)]
        rid = "RV-" + uuid.uuid4().hex[:10]
        restored: list[str] = []
        removed: list[str] = []
        review: list[str] = []
        failed: list[str] = []
        entries: list[dict[str, Any]] = []
        ckpts = [c for r in done for c in self.store.checkpoints(call_id=r.call_id) if not c.restored]
        have_ckpt = {c.call_id for c in ckpts}
        undo_n = 0
        for r in done:
            if r.call_id in self._undo:
                continue
            if r.call_id not in have_ckpt and r.intent != "read" and r.executed:
                review.append(f"{r.tool} {_short(r.args)}")
        if dry_run:
            return RevertReport(rid, agent_id, [r.call_id for r in done], [c.path for c in ckpts if c.existed],
                                [c.path for c in ckpts if not c.existed], sum(1 for r in done if r.call_id in self._undo),
                                review, [])
        for c in sorted(ckpts, key=lambda c: -c.id):
            p = Path(c.path)
            try:
                if p.is_symlink():                       # the agent put a link here: replace it, never write through it
                    p.unlink()
                before_existed = p.is_file()
                before = self.store.put_blob(p.read_bytes()) if before_existed else None
                if c.existed:
                    data = self.store.get_blob(c.blob or "")
                    p.parent.mkdir(parents=True, exist_ok=True)
                    tmp = p.with_name(p.name + ".aips-restore")
                    tmp.write_bytes(data)
                    if c.mode is not None:
                        os.chmod(tmp, c.mode)
                    tmp.replace(p)
                    restored.append(c.path)
                elif before_existed:
                    p.unlink()
                    removed.append(c.path)
                entries.append({"ckpt": c.id, "path": c.path, "before_existed": before_existed, "before": before})
            except (OSError, ValueError) as exc:
                failed.append(f"{c.path}: {exc}")
        for r in reversed(done):
            if r.call_id in self._undo:
                fn, kwargs, result = self._undo.pop(r.call_id)
                try:
                    fn(kwargs, result)
                    undo_n += 1
                except Exception as exc:  # noqa: BLE001 - report, keep reverting the rest
                    failed.append(f"undo {r.tool}: {exc}")
        self.store.mark_restored([e["ckpt"] for e in entries])
        self.store.mark_reverted([r.call_id for r in done])
        self.store.add_revert(rid, agent_id, self.clock.now(), by, entries)
        rep = RevertReport(rid, agent_id, [r.call_id for r in done], restored, removed, undo_n, review, failed)
        if self.audit is not None:
            self.audit.append(by, "agent.reverted", {"agent": agent_id, "revert": rid, "restored": len(restored),
                                                     "removed": len(removed), "undo_callbacks": undo_n,
                                                     "needs_review": review[:20], "failed": failed[:20]})
        return rep

    def undo_revert(self, revert_id: str) -> tuple[bool, str]:
        rv = self.store.get_revert(revert_id)
        if rv is None or rv["undone"]:
            return False, "unknown or already undone revert"
        bad = []
        for e in reversed(rv["entries"]):
            p = Path(e["path"])
            try:
                if e["before_existed"]:
                    p.parent.mkdir(parents=True, exist_ok=True)
                    p.write_bytes(self.store.get_blob(e["before"]))
                elif p.exists():
                    p.unlink()
            except (OSError, ValueError) as exc:
                bad.append(f"{p}: {exc}")
        self.store.mark_restored([e["ckpt"] for e in rv["entries"]], False)
        self.store.mark_revert_undone(revert_id)
        return not bad, f"undid revert {revert_id}" + (f"; failed: {'; '.join(bad)}" if bad else "")

    # ----------------------------------------------------------------------------------------- in-process
    def guarded(self, tool: str, fn: Callable[..., Any], *, agent_id: str, session_id: str | None = None,
                cwd: str | None = None, undo: Callable[[dict[str, Any], Any], Any] | None = None,
                approver: Callable[[ToolCall, AgentDecision], bool] | None = None) -> Callable[..., Any]:
        """Wrap a Python tool function so every call goes through the guard.

        ``undo(kwargs, result)`` reverses one call (used by ``revert``); ``approver(call, decision)`` is asked
        for ASK verdicts - without one, ASK is treated as BLOCK."""
        def wrapper(**kwargs: Any) -> Any:
            call = ToolCall(agent_id, tool, dict(kwargs), session_id, cwd)
            d = self.check(call)
            if d.verdict == Verdict.BLOCK or (d.verdict == Verdict.ASK and not (approver and approver(call, d))):
                raise ActionBlocked(d)
            try:
                result = fn(**kwargs)
            except Exception:
                self.record_result(d.call_id, False)
                raise
            self.record_result(d.call_id, True, result)
            if undo is not None:
                self._undo[d.call_id] = (undo, dict(kwargs), result)
            return result
        wrapper.__name__ = getattr(fn, "__name__", tool)
        wrapper.__doc__ = fn.__doc__
        return wrapper

    # ----------------------------------------------------------------------------------------- views
    def snapshot(self) -> dict[str, Any]:
        s = self.store.stats()
        s["frozen_agents"] = self.store.frozen()
        s["agents"] = self.store.agents()
        return s

    def history(self, agent_id: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        rows = self.store.calls(agent_id)[-limit:]
        return [{"call": r.call_id, "agent": r.agent, "ts": r.ts, "tool": r.tool, "intent": r.intent,
                 "verdict": r.verdict, "risk": r.risk, "reasons": r.reasons, "executed": r.executed,
                 "success": r.success, "reverted": r.reverted, "args": _short(r.args)} for r in rows]


def _bounded_files(root: Path, limit: int, max_entries: int = 20_000) -> tuple[list[Path], bool]:
    """Files under ``root``, stopping early: at most ``limit`` files and ``max_entries`` directory entries.

    Returns (files, truncated). A target like ``C:\\`` or ``~`` is never walked in full, so an agent cannot stall
    the guard by pointing a command at a huge tree.
    """
    files: list[Path] = []
    seen = 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        for f in sorted(filenames):
            seen += 1
            if os.path.islink(os.path.join(dirpath, f)):
                continue                                 # deleting a folder removes the link, not the file behind it
            files.append(Path(dirpath) / f)
            if len(files) > limit or seen > max_entries:
                return files[:limit], True
        seen += len(dirnames)
        if seen > max_entries:
            return files[:limit], True
    return files, False


def _dedupe(paths: list[Path]) -> list[Path]:
    seen, out = set(), []
    for p in paths:
        k = os.path.normcase(str(p))
        if k not in seen:
            seen.add(k)
            out.append(p)
    return out


def _within(p: Path, root: Path) -> bool:
    try:
        a = os.path.normcase(os.path.abspath(p))
        b = os.path.normcase(os.path.abspath(root))
        return os.path.commonpath([a, b]) == b
    except ValueError:                 # different drives on Windows
        return False


def _scratchpad(p: Path) -> bool:
    """Is this inside the scratch folder Claude Code gives a session (<temp>/claude.../<session>/scratchpad)?"""
    full = Path(os.path.abspath(p))
    for tmp in {Path(tempfile.gettempdir()), Path("/tmp")}:
        if _within(full, tmp):
            parts = full.parts[len(Path(os.path.abspath(tmp)).parts):]
            if len(parts) > 2 and parts[0].lower().startswith("claude") and "scratchpad" in parts[1:-1]:
                return True
    return False


def _aips_dirs() -> list[Path]:
    """Where the installed guard and its records live."""
    home = Path.home()
    return [home / ".aips", home / ".aips-agent"] + (
        [Path(os.environ["AIPS_AGENT_HOME"])] if os.environ.get("AIPS_AGENT_HOME") else [])


def _local(host: str) -> bool:
    return host in ("localhost", "127.0.0.1", "::1") or host.endswith(".localhost")


def _clip(args: dict[str, Any], limit: int = 20_000) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in (args or {}).items():
        if isinstance(v, str) and len(v) > limit:
            out[k] = v[:limit] + f"...[{len(v) - limit} more chars]"
        elif isinstance(v, (str, int, float, bool)) or v is None:
            out[k] = v
        else:
            s = json.dumps(v, default=str)
            out[k] = v if len(s) <= limit else s[:limit] + "...]"
    return out


def _short(args: dict[str, Any]) -> str:
    for k in SHELL_KEYS + PATH_KEYS + URL_KEYS:
        if isinstance(args.get(k), str):
            v = args[k].replace("\n", " ")
            return v[:160] + ("..." if len(v) > 160 else "")
    s = json.dumps(args, default=str)
    return s[:160] + ("..." if len(s) > 160 else "")
