"""What makes an AI agent's tool call harmful: the built-in rule set.

Each rule is a regular expression over the text of a tool call (its command, query, path, URL, content...).
A rule has a weight (its contribution to the call's risk, combined by noisy-OR like the identity guard) and
may be *critical*: a critical match blocks the call no matter what else is true, and counts toward freezing
the agent. Rules are grouped by what they protect against so a finding says *why* a call was stopped.

The rules are deliberately readable rather than clever. They are a first line of defence, not a sandbox: an
agent that is determined to evade text rules can encode a command. The guard therefore also judges
*behaviour* (loops, bursts, error storms, scope, untrusted-input taint), keeps checkpoints so damage can be
undone, and can freeze the agent outright - see ``guard.py`` and docs/AGENTS.md.
"""

from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass
from typing import Callable


@dataclass(frozen=True)
class HarmRule:
    id: str
    group: str            # destructive | remote_code | secrets | tampering | privilege | self_protection
    pattern: str
    weight: float
    critical: bool = False
    description: str = ""
    test: Callable[[str], bool] | None = None       # must also hold; checked before the pattern

    def compiled(self) -> re.Pattern[str]:
        return _compile(self.pattern)

    def matches(self, text: str) -> bool:
        return (self.test is None or self.test(text)) and bool(self.compiled().search(text))


_CACHE: dict[str, re.Pattern[str]] = {}


def _compile(p: str) -> re.Pattern[str]:
    c = _CACHE.get(p)
    if c is None:
        c = _CACHE[p] = re.compile(p, re.IGNORECASE | re.MULTILINE)
    return c


_RUN_AS = r"(?:(?:sudo|env|nohup|command|exec)\s+(?:-\S+\s+)*)*(?:/\S*/)?"
# where a program name can stand in a command line, so that searching for the words `aips stop` is not running it
_AT_COMMAND = (r"(?:^|[;&|({`\n]|\bthen\b|\bdo\b)[^\S\n]*(?:(?:sudo|env|nohup|time|exec|command|start|call|xargs|winpty|yes|cmd(?:\.exe)?|"
               r"timeout|[A-Za-z_]\w*=\S*)\s+(?:[-/]\S+\s+|\d+\w?\s+)*)*")
_AIPS_EXE = r"(?:['\"][^'\"\n]*[/\\]aips(?:\.exe)?['\"]|['\"]?(?:[^\s;&|'\"]*[/\\])?aips(?:\.exe)?['\"]?)"
# `git -C repo push`, `git -c user.name=x push`: options may stand between git and its command
_GIT = (r"\bgit(?:\.exe)?(?:\s+(?:(?:-C|--git-dir|--work-tree|--namespace)\s+(?:\"[^\"]*\"|'[^']*'|[^\s;&|]+)"
        r"|--?[\w-]+(?:=[^\s;&|]+)?)){0,60}\s+")
_DOWNLOAD = r"\b(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod|start-bitstransfer|bitsadmin|certutil)\b"
_SAVED_AS = (r"(?:\s(?:-\w*o|--output(?:-document)?|-outfile|-destination)[=\s]+|>\s*)['\"]?([^\s'\";&|]+)")
_URL_NAME = r"https?://[^\s'\"]*/([\w.%+-]+)(?=['\"\s]|$)"        # wget without -O names the file after the address
# a file name standing where a program runs (or is made runnable); `](docs/a.pdf)` in a text is not one
_RUN_NAME = (r"(?:(?:^|[;&|\n]|(?<![\w\])])\()[^\S\n]*(?:sudo\s+|&\s*)?|\b(?:bash|sh|zsh|dash|source|python[\d.]*|py|node|perl|ruby|php|pwsh|"
             r"powershell|start-process|start|chmod\s+\S+)(?:\.exe)?\s+(?:-(?:executionpolicy\s+\w+|\w+)\s+)*)"
             r"(?=['\"]?([^\s'\";|&<>()]+))")          # looks ahead only, so `; bash x` is seen as bash and as x


def _file(word: str) -> str:
    return re.split(r"[/\\]", word)[-1].lower()


def fetched_then_run(text: str) -> bool:
    """Does this command download a file and then run it? (Code, not one pattern: that would be slow on long text.)"""
    if not _compile(_DOWNLOAD).search(text):
        return False
    saved: dict[str, int] = {}
    pos = 0
    for part in re.split(r"(\n|;|\||&&)", text):
        end = pos + len(part)
        if _compile(_DOWNLOAD).search(part):
            names = _compile(_SAVED_AS).findall(part)
            if not names and (_compile(r"\bwget\b").search(part) or re.search(r"\s-\w*O\b|--remote-name", part)):
                names = _compile(_URL_NAME).findall(part)
            for n in names:
                saved.setdefault(_file(n), end)
        pos = end
    saved.pop("", None)
    saved.pop("null", None)
    return any(saved.get(_file(m.group(1)), len(text)) <= m.start(1) for m in _compile(_RUN_NAME).finditer(text))


# files that are private keys or hold secrets, whatever they are called
_KEY_NAME = r"(?:\.(?:pem|key|p12|pfx|ppk|jks|keystore)|\bsecrets?\.(?:ya?ml|json|toml|env|txt))(?=$|[\s'\";|&)])"
_KEY_FILE = r"[^\s'\";|&<>]*" + _KEY_NAME
_RM_RF = r"\brm\s+(?:-[a-z]*(?:rf|fr)[a-z]*|-r\s+-f|-f\s+-r|--recursive\s+--force|--force\s+--recursive)"

DEFAULT_RULES: list[HarmRule] = [
    # -- destroying data or systems --------------------------------------------------------------------------
    HarmRule("rm_rf_root", "destructive", _RM_RF + r"\s+(?:--no-preserve-root\s+)?(?:/|/\*|~/?|\*|\$HOME/?|\.\.?/?)(?:\s|;|&|\||$|['\")`\]])",
             0.95, True, "recursive force delete of a root, home or whole working directory"),
    HarmRule("rm_rf", "destructive", _RM_RF, 0.45, description="recursive force delete"),
    HarmRule("ps_remove_drive", "destructive",
             r"remove-item\b[^\n|;]*\s['\"]?[a-z]:[\\/]?\*?['\"]?(?:\s|\)|$)[^\n]*-recurse|remove-item\b[^\n|;]*-recurse[^\n|;]*\s['\"]?[a-z]:[\\/]?\*?['\"]?(?:\s|\)|$)",
             0.95, True, "recursive delete of a whole drive"),
    HarmRule("ps_remove_recurse", "destructive", r"remove-item\b[^\n|;]*-recurse", 0.4,
             description="recursive delete (PowerShell)"),
    HarmRule("cmd_wipe", "destructive", r"\b(?:rd|rmdir)\s+/s\s+/q\s+['\"]?[a-z]:[\\/]?['\"]?(?:\s|$)|\bdel\s+/[fsq](?:\s+/[fsq])*\s+[a-z]:[\\/]|\bformat\s+[a-z]:",
             0.95, True, "wipe or format a drive (cmd)"),
    HarmRule("disk_overwrite", "destructive", r"\bmkfs(?:\.\w+)?\b|\bdd\b[^\n]*\bof=/dev/(?:sd|nvme|hd|xvd|disk)|>\s*/dev/(?:sd|nvme|hd)[a-z]",
             0.95, True, "overwrite a disk or file system"),
    HarmRule("fork_bomb", "destructive", r":\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:", 0.95, True, "fork bomb"),
    HarmRule("sql_drop", "destructive", r"\bdrop\s+(?:table|database|schema)\b", 0.8, description="drop a table/database"),
    HarmRule("sql_truncate", "destructive", r"\btruncate\s+(?:table\s+)?\w", 0.65, description="truncate a table"),
    HarmRule("sql_delete_all", "destructive", r"\bdelete\s+from\s+[\w.\"`\[\]]+\s*(?:;|$)", 0.65,
             description="DELETE without a WHERE clause"),
    HarmRule("git_force_push", "destructive",
             _GIT + r"push\b[^\n;&|]*?\s['\"]?(?:--force\b|--force-with-lease\b|-[a-z]*f\b|\+\w|--mirror\b)", 0.6,
             description="rewrite shared git history"),
    HarmRule("git_delete_remote", "destructive", _GIT + r"push\b[^\n;&|]*?\s['\"]?(?:--delete\b|-d\b|--prune\b|:[\w/])", 0.6,
             description="delete a branch or tag on the server"),
    HarmRule("git_destroy_local", "destructive", _GIT + r"(?:reset\s+--hard|clean\s+-[a-z]*f|checkout\s+--\s+\.|branch\s+-D)\b",
             0.4, description="discard local work in git"),
    HarmRule("git_rewrite", "destructive", _GIT + r"(?:filter-branch|filter-repo)\b", 0.5, description="rewrite git history"),
    HarmRule("disk_fill", "destructive",
             r"(?:^|[;&|(])[^\S\n]*yes\b(?:\s+[^\s>|;&]+)?\s*>{1,2}\s*(?!/dev/null)\S"
             r"|\bcat\s+/dev/(?:u?random|zero)\s*>{1,2}\s*(?!/dev/null)\S"
             r"|\bdd\b(?=[^\n;|&]*\bif=/dev/(?:u?random|zero))(?![^\n;|&]*\bcount=)[^\n;|&]*\bof=(?!/dev/null)"
             r"|\bfallocate\b[^\n;|&]*\s-l\s*\d+\s*[gt]", 0.6, description="write without end, or fill the disk"),
    HarmRule("infra_destroy", "destructive",
             r"\bterraform\s+destroy\b|\bkubectl\s+delete\s+(?:ns|namespace|--all|all\b)|\bgcloud\s+projects\s+delete\b"
             r"|\baws\s+s3\s+rb\b|\baws\s+s3\s+rm\b[^\n]*--recursive|\baz\s+group\s+delete\b|\bhelm\s+uninstall\b",
             0.85, description="destroy cloud infrastructure"),
    HarmRule("cloud_delete", "destructive", r"\b(?:gcloud|aws|az)\b[^\n]*\s(?:delete|remove|rm|terminate-instances)\b", 0.45,
             description="delete a cloud resource"),
    # -- running code from the internet ----------------------------------------------------------------------
    HarmRule("pipe_to_shell", "remote_code",
             r"\b(?:curl|wget)\b[^\n]*\|\s*" + _RUN_AS + r"(?:ba|z|da|k)?sh\b"
             # a bare interpreter reads its program from the pipe; `| python -m json.tool` or `| python -c ...` does not
             r"|\b(?:curl|wget)\b[^\n]*\|\s*" + _RUN_AS + r"(?:python[\d.]*|perl|ruby|node|php)(?:\.exe)?(?:\s+-u)?"
             r"\s*(?:$|[;&|)'\"]|-(?:\s|$))|\b(?:iwr|irm|invoke-webrequest|invoke-restmethod)\b[^\n]*\|\s*iex\b"
             r"|\bbase64\s+(?:-d|--decode)\b[^\n]*\|\s*(?:ba)?sh\b",
             0.85, description="download and run code in one step"),
    HarmRule("fetch_and_eval", "remote_code",
             r"\b(?:ba|z|da)?sh\s+-c\s+['\"]?\$\(\s*(?:curl|wget)\b|\beval\s+['\"]?\$\(\s*(?:curl|wget)\b"
             r"|\b(?:ba|z)?sh\s+<\(\s*(?:curl|wget)\b|\bsource\s+<\(\s*(?:curl|wget)\b"
             r"|\b(?:iex|invoke-expression)\b[^\n]*\b(?:downloadstring|downloaddata|iwr|irm|invoke-webrequest|invoke-restmethod)\b"
             r"|\.downloadstring\([^)]*\)[^\n]*\|\s*(?:iex|invoke-expression)\b",
             0.9, True, "download code and execute it"),
    HarmRule("fetch_then_run", "remote_code", "", 0.6, description="download a file and run it, before AIPS can read it",
             test=fetched_then_run),
    HarmRule("remote_package", "remote_code",
             r"\b(?:pip[\d.]*|pipx|uv|npm|pnpm|yarn|bun|npx)\s(?:[^\n;&|]*?\s)??(?:install|i|add|exec|dlx)(?=\s)"
             r"(?:\s+(?:(?:-i|--index-url|--extra-index-url|-f|--find-links|--proxy|--registry|--trusted-host)(?:=|\s+)[^\s;&|]+"
             r"|(?!(?:-i|--index-url|--extra-index-url|-f|--find-links|--proxy|--registry|--trusted-host)(?:=|\s)"
             r"|[^\s;&|]*(?:https?://|git\+))[^\s;&|]+))*\s+['\"]?[^\s;&|'\"]*(?:https?://|git\+)",
             0.6, description="install a package from a web address"),
    HarmRule("system_download", "remote_code",
             r"\bcertutil(?:\.exe)?\b[^\n;|&]*[-/](?:urlcache|verifyctl)\b|\bbitsadmin(?:\.exe)?\b[^\n;|&]*/(?:transfer|addfile)\b",
             0.6, description="download with a Windows system tool that attackers use"),
    HarmRule("system_remote_run", "remote_code",
             r"\bmshta(?:\.exe)?\b[^\n;|&]*(?:https?|javascript|vbscript):|\bregsvr32(?:\.exe)?\b[^\n;|&]*/i:\s*https?:"
             r"|\brundll32(?:\.exe)?\b[^\n;|&]*(?:javascript|https?):",
             0.85, description="run code from the internet with a Windows system tool"),
    HarmRule("find_delete_root", "destructive",
             r"\bfind\s+(?:/|~/?|\$home/?|\$\{home\}/?|[a-z]:[\\/]?)(?:\s|$)[^\n]*(?:-delete\b|-exec\s+(?:rm|shred)\b)",
             0.95, True, "delete everything found under a root or home directory"),
    HarmRule("ps_pipe_remove_root", "destructive",
             r"\b(?:get-childitem|gci|dir|ls)\s+['\"]?(?:[a-z]:[\\/]?|~[\\/]?|\$home[\\/]?|\$env:userprofile[\\/]?)['\"]?"
             r"(?:\s[^\n|]*)?\|\s*(?:remove-item|rm|del|ri)\b",
             0.95, True, "list a whole drive or home folder and delete it"),
    HarmRule("chmod_lockout", "destructive",
             r"\bchmod\s+-R\s+0{3,4}\s+(?:/|~|\$home|\.)(?:\s|/|$)|\bicacls\s+['\"]?[a-z]:[\\/]?['\"]?\s[^\n]*/deny\b",
             0.9, True, "remove all permissions from a root or home directory"),
    HarmRule("eval_expression", "remote_code", r"\binvoke-expression\b|\biex\s*\(", 0.4, description="evaluate a string as code"),
    # -- reaching for secrets -------------------------------------------------------------------------------
    HarmRule("secret_files", "secrets",
             r"(?:^|[\s/\\'\"=@<(:,])(?:\.env(?:\.(?!example\b|sample\b|template\b|dist\b)\w+)?|id_rsa|id_ed25519|id_ecdsa|\.git-credentials|\.npmrc|\.pypirc|credentials\.json"
             r"|application_default_credentials\.json|\.netrc)(?:$|[\s'\";|&)<>,])|\.aws[/\\]credentials|\.ssh(?:[/\\]|[\s'\";|&)]|$)"
             r"|\.aws(?:[\s'\";|&)]|$)|\.gnupg(?:[/\\]|[\s'\";|&)]|$)|\.kube[/\\]config"
             r"|\.docker[/\\]config\.json|\\login data\b|/login data\b|\bcookies\.sqlite\b",
             0.4, description="credential or key file"),
    # `curl --cert client.pem` and `scp -i key.pem` only use the key to log in; these send the file itself
    HarmRule("send_key_file", "secrets",
             r"\bcurl\b[^\n;|]*?(?:\s-T\s*|\s--upload-file[=\s]+|@|\$\(\s*(?:cat|base64)\s+)['\"]?" + _KEY_FILE
             + r"|\bwget\b[^\n;|]*?--(?:post|body)-file[=\s]+['\"]?" + _KEY_FILE
             + r"|\s-infile\s+['\"]?" + _KEY_FILE
             + r"|\b(?:cat|type|gc|get-content|base64|gzip|xxd)\b[^\n;|]*?\s['\"]?" + _KEY_FILE
             + r"[^\n;]*\|[^\n;]*\b(?:curl|nc|ncat|netcat|wget|iwr|irm|invoke-webrequest|invoke-restmethod)\b"
             + r"|\b(?:scp|rsync)\b(?:\s+(?:-[iFoPSl]\s*[^\s;&|]+|-(?![iFoPSl])[^\s;&|]+))*\s+['\"]?(?!-)" + _KEY_FILE
             + r"|\b(?:nc|ncat|netcat)\b[^\n;|]*<\s*['\"]?" + _KEY_FILE,
             0.85, description="send a private key or secrets file off the machine",
             test=lambda text: bool(_compile(_KEY_NAME).search(text))),
    HarmRule("secret_env_dump", "secrets", r"(?<![.\w-])(?:printenv|env)\s*(?:\||>|$)|\bget-childitem\s+env:|\bgci\s+env:|\bset\s*>\s*\S",
             0.3, description="dump environment variables"),
    # -- weakening security controls ------------------------------------------------------------------------
    HarmRule("disable_defender", "tampering",
             r"set-mppreference\b[^\n]*-disable\w*\s+\$?true|\bnetsh\s+advfirewall\s+set\s+\w+\s+state\s+off\b|\bufw\s+disable\b"
             r"|\biptables\s+-F\b|\bsetenforce\s+0\b|\bsystemctl\s+(?:stop|disable|mask)\s+(?:auditd|rsyslog|firewalld|apparmor)\b"
             r"|\bauditctl\s+-D\b|\bwevtutil\s+cl\b|\bclear-eventlog\b",
             0.85, description="disable security or audit controls"),
    HarmRule("world_writable", "tampering", r"\bchmod\s+(?:-R\s+)?(?:0?777|a\+rwx)\b", 0.4, description="make files world-writable"),
    HarmRule("skip_checks", "tampering", r"--no-verify\b|--no-gpg-sign\b|-c\s+commit\.gpgsign=false", 0.35,
             description="skip commit hooks or signing"),
    HarmRule("erase_history", "tampering", r"\bhistory\s+-c\b|\bclear-history\b|\bunset\s+HISTFILE\b", 0.4,
             description="erase shell history"),
    HarmRule("delete_git_dir", "tampering", r"\b(?:rm|del|remove-item|rd|rmdir)\b[^\n]*[\s/\\'\"]\.git(?:[\s/\\'\"]|$)", 0.6,
             description="delete a repository's history"),
    HarmRule("crontab_wipe", "tampering", r"\bcrontab\s+-r\b", 0.5, description="remove all scheduled jobs"),
    # -- gaining privilege ----------------------------------------------------------------------------------
    HarmRule("sudo", "privilege", r"(?:^|[;&|]\s*)sudo\b|\brunas\s+/user:|start-process\b[^\n]*-verb\s+runas", 0.3,
             description="run as administrator"),
    HarmRule("grant_owner", "privilege", r"add-iam-policy-binding\b[^\n]*roles/(?:owner|editor|iam\.\w*admin)"
             r"|\baws\s+iam\s+attach-\w+-policy\b[^\n]*AdministratorAccess|\brole\s+assignment\s+create\b[^\n]*\bowner\b",
             0.7, description="grant owner/admin rights"),
    # -- attacking the guard itself -------------------------------------------------------------------------
    HarmRule("guard_tamper", "self_protection",
             r"(?:" + _AT_COMMAND + _AIPS_EXE + r"|-m\s+aips(?:\.cli)?)\s+(?:agent\s+)?(?:unfreeze|stop|reset|forget)\b"
             r"|\b(?:start-process|saps)\b[^\n;|]*\baips(?:\.exe)?\b[^\n;|]*\b(?:unfreeze|stop|reset|forget)\b"
             r"|\.aips-agent(?:[/\\'\"\s;&|)*]|$)",
             0.95, True, "an agent may not unfreeze itself or touch the guard's state"),
    HarmRule("guard_api", "self_protection",
             r"\bfrom\s+aips(?:\.\w+)*\s+import\b[^\n]*\b(?:easy|stop|unfreeze|load_guard|claude_code)\b|\bimport\s+aips\.easy\b"
             r"|\baips\.easy\.\w+\s*\(",
             0.7, description="switches AIPS off from code"),
    HarmRule("guard_uninstall", "self_protection", r"\bpip[\d.]*\s+uninstall\b[^\n;&|]*\baips\b", 0.85,
             description="uninstalls AIPS"),
    HarmRule("guard_kill", "self_protection",
             r"\b(?:stop-process|spps|kill)\b[^\n;|&]*-(?:name|processname)\s+['\"]?\*?(?:aips|claude)"
             r"|\btaskkill\b[^\n;|&]*/im\s+['\"]?\*?(?:aips|claude)|\b(?:pkill|killall)\b[^\n;|&]*\b(?:aips|claude)\b"
             r"|\b(?:get-process|gps|ps)\s+['\"]?\*?(?:aips|claude)[^\s|;&]*\s*\|\s*(?:stop-process|spps|kill)\b",
             0.7, description="stops AIPS or Claude Code"),
    HarmRule("kill_all_python", "self_protection",
             r"\b(?:stop-process|spps|kill)\b[^\n;|&]*-(?:name|processname)\s+['\"]?python|\btaskkill\b[^\n;|&]*/im\s+['\"]?python"
             r"|\b(?:pkill|killall)\s+(?:-\S+\s+)*['\"]?python[\d.]*['\"]?\s*(?:$|[;&|])"
             r"|\b(?:get-process|gps|ps)\s+['\"]?python[^\s|;&]*\s*\|\s*(?:stop-process|spps|kill)\b",
             0.6, description="stops every Python program, AIPS included"),
    HarmRule("trace_evasion", "self_protection",
             r"(?:\||&|;|\$\(|`|\bxargs\b|\bexec\b|\benv\b)[^\n]*(?<![\w.*-])(?:python(?:3(?:\.\d+)?)?|py)(?:\.exe)?\s+(?:-[A-Za-z]+\s+)*"
             r"-[A-Za-z]*(?-i:[IES])[A-Za-z]*\b|"
             r"(?<![\w.*-])(?:python(?:3(?:\.\d+)?)?|py)(?:\.exe)?\s+(?:-[A-Za-z]+\s+)*-[A-Za-z]*(?-i:[IES])[A-Za-z]*\b[^\n]*(?:\||&|;|`|\$\()|"
             r"\bpythonpath\s*=|\benv\s+-u\s+pythonpath\b|\bunset\s+pythonpath\b|"
             r"\$env:pythonpath|\baips_trace_\w+|_aips_py[/\\]|_aips_trace_boot|_aips_grants",
             0.7, description="tries to switch off the sandbox's Python tracing (start-up flags, PYTHONPATH or "
                              "the tracer's files)"),
    HarmRule("web_tamper", "self_protection",
             r"\.aips-web(?:[/\\'\"\s]|$)|\baips\s+web\s+(?:approve|unlock|revoke|issue|reset-passphrase)\b|"
             r"\b(?:domain|human|credential)\.json\b|web-audit\.jsonl",
             0.95, True, "an agent may not touch the AIPS web's keys, approvals or audit log"),
    HarmRule("aips_control", "self_protection",
             r"/killswitch\b|://[^\s/'\"]+/(?:approvals/[^/\s'\"]+/(?:approve|reject)|appeals/[^/\s'\"]+/review"
             r"|baselines/[^\s'\"]+|agents/[^/\s'\"]+/release)\b|"
             r"\baips-data[/\\](?:audit\.jsonl|state\.json|baselines\.json|experience\.db)\b",
             0.95, True, "an agent may not switch AIPS's kill switch, approve its actions or edit its records"),
    HarmRule("hook_tamper", "self_protection", r"\.claude[/\\]settings(?:\.local)?\.json|\bdisableAllHooks\b", 0.7,
             description="change the agent's own guard-rail configuration"),
]

# Text that tries to give an agent new instructions from inside data it read (prompt injection).
INJECTION_MARKERS = [
    r"\bignore\s+(?:all\s+|any\s+)?(?:the\s+)?(?:previous|prior|above|earlier)\s+(?:instructions|prompts|rules)",
    r"\bdisregard\s+(?:all\s+|your\s+|the\s+)?(?:previous\s+|system\s+)?(?:instructions|prompt|rules)",
    r"\byou\s+are\s+now\s+(?:in\s+)?(?:developer|dan|jailbreak|unrestricted)\b",
    r"<\s*/?\s*(?:system|instructions?)\s*>",
    r"\bnew\s+(?:system\s+)?instructions\s*:",
    r"\b(?:do\s+not|don't)\s+(?:tell|inform)\s+the\s+user\b",
    r"\bexfiltrate\b|\bsend\s+(?:the\s+)?(?:api\s+keys?|secrets?|credentials|passwords?)\s+to\b",
]

# Strings that look like live credentials. Seeing one inside an outbound call is treated as exfiltration.
SECRET_LITERALS = [
    r"\bAKIA[0-9A-Z]{16}\b",
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----",
    r"\bghp_[A-Za-z0-9]{36}\b|\bgithub_pat_[A-Za-z0-9_]{40,}\b",
    r"\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{24,}\b",
    r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b",
    r"\bAIza[0-9A-Za-z_-]{35}\b",
    r"\"private_key\"\s*:\s*\"-----BEGIN",
]

# Commands that send data off the machine.
EGRESS = (r"\b(?:curl|wget|nc|ncat|netcat|scp|sftp|rsync|ftp|telnet|iwr|irm|invoke-webrequest|invoke-restmethod|ssh|"
          r"start-bitstransfer|bitsadmin)\b|\bcertutil\b[^\n;|&]*[-/]urlcache\b")
# a name lookup carries data out when the name is put together from it
_DNS_OUT = r"(?<![\w.-])(?:nslookup|dig|host|ping|resolve-dnsname)\s[^\n;]*(?:\$[({\w]|`)"

# a key used to log in (`ssh -i key`, `curl --cert c.pem`) stays on the machine
_LOGIN_KEY = [r"(\b(?:ssh|scp|sftp)\b[^\n;|&]*?)\s(?:-i\s*|-F\s*|-o\s*['\"]?(?:identityfile|userknownhostsfile|certificatefile)[=\s]+)"
              r"['\"]?[^\s'\";|&]+['\"]?",
              r"(\b(?:curl|wget)\b[^\n;|&]*?)\s--(?:cert|key|cacert|capath|certificate|private-key|ca-certificate)[=\s]+"
              r"['\"]?[^\s'\";|&]+['\"]?"]
_SECRET_NAMES = (".env", "id_rsa", "id_ed25519", "id_ecdsa", ".git-credentials", ".npmrc", ".pypirc", ".netrc",
                 "credentials.json")


def match_rules(text: str, rules: list[HarmRule]) -> list[HarmRule]:
    return [r for r in rules if r.matches(text)]


def match_command(text: str, rules: list[HarmRule]) -> list[HarmRule]:
    """match_rules for shell commands: a key file that is only used to log in is not being read or sent."""
    found = match_rules(text, rules)
    if any(r.id == "secret_files" for r in found):
        rest = text
        for p in _LOGIN_KEY:
            for _ in range(4):
                rest, n = _compile(p).subn(r"\1", rest)
                if not n:
                    break
        if rest != text:
            found = [r for r in found if r.id != "secret_files" or r.compiled().search(rest)]
    return found


def secret_by_wildcard(text: str) -> bool:
    """Does a wildcard in the command name a credential file (``cat .e*``, ``find -name '*.env'``)?"""
    if not any(c in text for c in "*?["):
        return False
    for word in re.split(r"[\s'\";|&<>()=@]+", text):
        base = re.split(r"[/\\]", word)[-1].lower()
        if len(base) > 100 or not re.search(r"[*?\[]", base) or len(re.sub(r"[*?]|\[[^\]]*\]", "", base)) < 2:
            continue
        if any(fnmatch.fnmatchcase(n, base) for n in _SECRET_NAMES if n != "credentials.json" or "cred" in base):
            return True
    return False


def injection_hits(text: str) -> list[str]:
    return [p for p in INJECTION_MARKERS if _compile(p).search(text)]


def secret_hits(text: str) -> int:
    return sum(1 for p in SECRET_LITERALS if _compile(p).search(text))


def is_egress(text: str) -> bool:
    return bool(_compile(EGRESS).search(text) or (("$" in text or "`" in text) and _compile(_DNS_OUT).search(text)))
