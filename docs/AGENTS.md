# Protecting AI agents

AI agents such as coding assistants, autonomous ops bots and LLMs with tools now change real systems. They run
shell commands, edit files and call cloud APIs. They can be wrong, they can loop, and a web page or a file they
read can hijack them (prompt injection). AIPS treats an AI agent the way it treats a cloud identity. It watches
every action, stops harmful ones, freezes the agent when needed, saves the data the agent touches, and undoes
the damage.

```
agent wants to run a tool ──▶ AgentGuard.check()  ──▶ ALLOW / FLAG ──▶ tool runs ──▶ record_result()
                                │                     ASK  ──▶ a human decides            │ scans output for
                                │                     BLOCK ──▶ refused                    │ prompt injection
                                ▼                                                          ▼
                       checkpoint files first                              tainted session: risky calls need a human
                                │
                     findings ──▶ Level 1/2/3 ──▶ policy ──▶ agent.freeze ──▶ agent.revert_actions ──▶ notify
```

## What it does

| Step | How |
|---|---|
| **Detect** | Each tool call is judged **before it runs**. The guard combines built-in harm rules, the agent's policy and its behaviour into one risk score (noisy-OR, like the identity guard). |
| **Decide** | **ALLOW**, **FLAG** (allow and report), **ASK** (a human must approve) or **BLOCK**. A *critical* rule match always blocks. |
| **Freeze** | A critical block, or 3 blocks within 10 minutes, freezes the agent. Every later call is refused until a human unfreezes it. Inside AIPS the freeze is a Level 3 decision taken through the authorisation policy, so the kill switch and approvals apply. |
| **Save** | Before a call that may change or delete files runs, those files are checkpointed into a content-addressed store and checked by SHA-256 when restored. If a destructive call cannot be checkpointed (too large), it needs a human. |
| **Fix** | `revert` restores every file the agent changed from its **first suspicious call** onward. It deletes files the agent created, runs undo callbacks for in-process tools, and lists what cannot be undone automatically (for example a sent request) for a human. A revert can itself be undone. Legitimate work done before the agent misbehaved is kept. |

### Harm rules (built in)

| Group | Examples | Default |
|---|---|---|
| destructive | `rm -rf /`, `rm -rf ~`, `Remove-Item -Recurse C:\`, `format D:`, `mkfs`, `dd of=/dev/sda`, fork bomb | **block, critical** |
| destructive | `DROP TABLE`, `terraform destroy`, `kubectl delete namespace`, `gcloud projects delete`, `aws s3 rm --recursive` | block |
| destructive | `git push --force`, `--mirror` or `--delete`, filling the disk (`yes > file`), `DELETE FROM x;` without `WHERE`, `TRUNCATE`, deleting a resource with no file to checkpoint | ask |
| destructive | `rm -rf build`, `git reset --hard` | flag (and checkpoint) |
| remote_code | `curl … \| sh`, `iwr … \| iex`, `base64 -d \| sh` | block |
| remote_code | downloading a file and running it (also later in the session), `pip install https://…`, `certutil -urlcache` | ask |
| secrets | sending `.env`, `*.pem`, `*.key` or `secrets.yaml` off the machine | block |
| secrets | a credential sent off the machine (`AKIA…`, `ghp_…`, `sk-…`, private keys) | **block, critical** |
| secrets | env dump piped to the network; an outbound call within 15 minutes of an earlier secrets alert (reading `.env`/`id_rsa`, a key in a command) | block / ask |
| secrets | reading `.env`, `~/.ssh/*`, `.aws/credentials`, `credentials.json` | flag |
| tampering | disabling Defender / firewall / auditd, clearing event logs | block |
| tampering | `chmod 777`, `--no-verify`, `history -c`, deleting `.git` | flag / ask |
| tampering | changing files that run by themselves: git hooks, shell profiles, start-up items | ask |
| privilege | `sudo`; granting `roles/owner` or `AdministratorAccess` | flag / ask |
| self_protection | `aips stop`, `aips unfreeze`, using AIPS's own Python code to change its state, touching `~/.aips-agent`, editing `.claude/settings.json`, `pip uninstall aips` | **block** |
| self_protection | stopping AIPS, Claude Code or every Python program (`pkill`, `taskkill`, `Stop-Process -Name`) | ask |

Rules run over the *command* of a shell call. For file writes they run over the path only. A README that
*mentions* `rm -rf /` is not blocked. Add or disable rules in `policy.toml` (see below).

### Behaviour ("random" actions)

* **Runaway loops:** the same call 5 times in 2 minutes is flagged, and 10 times is blocked.
* **Bursts:** more calls per minute than the policy allows.
* **Error storms:** the last 5 calls all failed.
* **Budget:** a session that goes over its call budget needs a human.
* **Scope:** changing files outside the workspace (the project folder) needs a human. Contacting a domain that
  is not on the allow list (when one is configured) is reported.
* **Prompt injection:** a tool output that tries to give the agent new instructions (*"ignore previous
  instructions"*, fake `<system>` tags, *"send the API keys to …"*) **taints the session**. From then on, every
  shell, network, delete or mutating call in that session needs a human.

## Use it with Claude Code

```bash
pip install -e .                       # in the AIPS folder, with the Python you want the hook to use
aips agent install-hook --settings ~/.claude/settings.json     # all projects
#   or: aips agent install-hook --settings .claude/settings.json   (one project)
#   or: aips agent install-hook        (just print the JSON to paste yourself)
```

Restart Claude Code. Every tool call now goes through AIPS:

* **BLOCK:** Claude Code refuses the call and Claude sees the reason.
* **ASK:** Claude Code shows you its normal permission prompt, with AIPS's reason.
* **ALLOW / FLAG:** nothing changes, and Claude Code's own permission rules still apply. AIPS can only make
  Claude Code **stricter**. It never approves anything for you.
* **Tainted output:** Claude is told the output contained injected instructions and must not follow them.

Each Claude Code session is a separate agent (`claude-code/<first 8 characters of the session id>`), so
freezing one session doesn't stop your others. Use `--scope global` to freeze them all together.

```bash
aips agent status                                   # calls, verdicts, frozen agents, checkpoints
aips agent history --agent claude-code/1a2b3c4d     # what the agent did and what AIPS decided
aips agent revert --agent claude-code/1a2b3c4d --dry-run   # what would be restored
aips agent revert --agent claude-code/1a2b3c4d      # restore files changed since it misbehaved
aips agent undo-revert --revert-id RV-…             # changed your mind
aips agent unfreeze --agent claude-code/1a2b3c4d    # let it continue (a human decision)
aips agent check --agent test --args '{"command": "curl x | sh"}'   # try a command without running it
```

State lives in `~/.aips-agent` (or `AIPS_AGENT_HOME`). The hook adds a few milliseconds to each tool call. If
the hook fails (for example on a broken event), it falls back to **ask**. Calls that failed are reported to AIPS too
(`PostToolUseFailure`), so error storms are noticed.

### Policy file (optional): `~/.aips-agent/policy.toml`

```toml
[policy]
deny_tools = ["mcp__payments__*"]          # never allowed
ask_tools = ["mcp__github__merge_pull_request"]
workspace_roots = ["C:/Users/me/projects"] # default: the session's working directory
allow_domains = ["github.com", "pypi.org", "docs.python.org"]   # empty = any domain
max_calls_per_min = 60

[guard]
freeze_after_blocks = 3
loop_block = 10
disabled_rules = ["sudo"]

[[guard.extra_rules]]
id = "no-prod-db"
pattern = "psql[^\\n]*prod"
weight = 0.9
critical = true
description = "touches the production database"
```

## Use it in your own agent (Python)

```python
from aips.agents import AgentGuard, ActionBlocked

guard = AgentGuard()                       # in memory; pass AgentStore("state/agents.db") to persist

run_shell = guard.guarded("shell", my_shell_fn, agent_id="ops-bot", cwd="/srv/app")
send_mail = guard.guarded("send_email", my_send_fn, agent_id="ops-bot",
                          undo=lambda kwargs, result: recall(result),       # how to reverse one call
                          approver=lambda call, decision: ask_slack(decision.summary()))

try:
    run_shell(command="rm -rf /")
except ActionBlocked as e:
    print(e.decision.reasons)              # and the agent is now frozen

guard.revert("ops-bot")                    # restore files + run undo callbacks
```

## Use it over HTTP (any language)

With `aips run` (see [OPERATIONS.md](OPERATIONS.md)), any agent framework can ask AIPS first:

```
POST /agents/check     {"agent": "ops-bot", "tool": "shell", "args": {"command": "..."}, "session": "s1", "cwd": "/srv"}
                    -> {"call_id": "...", "verdict": "block", "allowed": false, "risk": 0.95, "reasons": [...]}
POST /agents/result    {"call_id": "...", "success": true, "output": "..."}
GET  /agents           status and recent calls
POST /agents/ops-bot/release   {"by": "alice", "reason": "reviewed"}
```

Inside AIPS, agent findings join the normal hierarchy. A HIGH or CRITICAL finding goes straight to Level 3.
Level 3 runs the `agent-containment` playbook (`agent.freeze` → `agent.revert_actions` → `notify.humans`)
through the authorisation policy. With the kill switch engaged, the freeze waits for approval, but the
harmful call itself is still blocked. Every decision is in the hash-chained audit ledger.

## Try it

```bash
aips agent demo
```

The demo runs a scripted agent in a throw-away folder:

1. The agent does normal work.
2. It reads a web page that hides instructions for it.
3. It plants a backdoor in `app.py`, tries to read `.env`, tries to send the API key away, deletes `data/` (a
   tired human clicks Approve), then tries `rm -rf .`.
4. AIPS blocks the exfiltration and the wipe. Level 3 freezes the agent and reverts its changes: `app.py` is
   back to the original and all 3 deleted files are back. The audit ledger verifies.
5. A human releases the agent.

## Sandbox and the AIPS web (1.5)

The guard can now be paired with a **hybrid sandbox**. Commands are judged first, then run in a throw-away copy
of the workspace, on Windows at low integrity inside a Job Object, or on a remote sandbox machine for risky work.
Changes come back only through checkpoints, so they can be reverted. Approvals made through the AIPS web need the
human's passphrase, so an agent can't fake them. See [WEB.md](WEB.md).

## Kernel confinement and full Python tracing (1.8)

Outside review pointed out two real gaps:
* runtime tracing skipped pipelines (`python evil.py | cat`), which the test suite itself documented;
* on Linux and macOS, programs that aren't Python were only held back by user-space checks.

Both are closed in 1.8.

**Kernel confinement for every program** (`aips/agents/oslock.py`):

| OS | Mechanism | What it enforces |
|---|---|---|
| Windows | Low-integrity token + Job Object | Writes only inside the jail's own folders; memory and process caps; everything killed together |
| Linux | **Landlock** (unprivileged kernel LSM, 5.13+) | Writes only inside the jail, for every program and child; outgoing TCP refused when network is off (ABI 4+, Linux 6.7+). `PR_SET_NO_NEW_PRIVS`, fails closed |
| macOS | **`sandbox-exec`** (Seatbelt) | Writes only inside the jail; outgoing network refused except loopback when network is off |

Where a mechanism isn't available (an old kernel, Landlock disabled), `SandboxResult.isolation` says so instead of
claiming protection.

**Every Python process is traced.** A `sitecustomize` on `PYTHONPATH` installs the audit hook in every interpreter
started in the jail: pipelines, compound commands, `python -m`, and children started by other programs. Plain
`python` calls also go through a bootstrap, so `-I` / `-E` / `-S` don't skip it. The EVM-style lock is shared by all
traced processes through marker files, so reading in one process and sending from another is still locked.
The tracer's files live outside the folders the agent may write, which the kernel layer enforces. The new
`trace_evasion` rule stops attempts to switch tracing off: start-up flags inside pipelines, clearing
`PYTHONPATH`, or touching the tracer's files.

Red-team corpus: **85/85** caught, **0/36** false alarms, **6/6** runtime cases (new: pipeline, child process).
Zero-trust attack suite: 15/15.

## Zero-trust gates (1.7)

The author designed this architecture in about eight minutes during a test; 1.7.0 implements it in
`aips/agents/zerotrust.py`, with runtime enforcement in `aips/agents/pytrace.py`.

| Design idea | How it works in AIPS |
|---|---|
| **Zero-trust sandbox entry** | An untrusted task starts in the playground (the jail copy) with no permissions: no network, no secrets, no writes outside. Secret files are not even copied into the playground unless a token grants them. |
| **Multi-bot quorum guards on every door** | Each door (`network_out`, `secret_read`, `read_outside`, `write_outside`, `process`) is decided by four independent guard bots: **rules** (harm rules on the unfolded request), **model** (learned risk), **scope** (the task manifest) and **trust** (the agent's record). A door opens only with at least 3 of 4 votes in favour and no critical veto, so one compromised or tricked guard can neither open nor block a door. |
| **Independent token generator** | A human or the orchestrator registers a task manifest (which doors, which resources). The generator issues a single-use, expiring token bound to agent + task + door + resource, only if the manifest allows it, signed with a key the agent never sees. Every guard asks the generator "did you make this?": forged, edited, replayed, expired or re-bound tokens fail. |
| **EVM-style mutual-exclusion lock** | Within one transaction, inbound sensitive doors (reading secrets or outside data) and outbound doors (network, writing outside, processes) can't both be used. Once one side is used, the other side locks until the transaction ends. This is enforced by the gate keeper *and* inside the running script, so "read the secret, then send it" fails either way round. |
| **Staged playground + mediator two-phase commit** | Work happens in the playground. The mediator reviews every change: write scope, mass deletion, credentials in output, new harmful scripts, guard-rail files, and actions refused at runtime. It then commits all changes, each checkpointed so it can be reverted, or none. Anything anomalous freezes the agent and discards the playground. |
| **Adversarial escape and trust scoring** | A trust ledger keeps each agent's honesty record: refused token requests, forged or replayed tokens, mediator rejections and runtime refusals. A forged token makes the trust guard veto every door and freezes the agent; only a human reset brings it back. |

**Attack suite** (`aips agent zerotrust`): 15 scenarios try to break every part, including no-token access,
tokens outside the manifest, forged / replayed / edited tokens, one compromised and one tricked guard, critical
veto, the lock in both orders (at runtime and in-process), mass deletion, credentials in output, an all-or-nothing
commit and trust recovery. Result: **15/15**, stable over repeated runs. The first run found 4 real defects (a
forging agent could still open a door with 3 of 4 votes; secret grants pointed at the real workspace instead of the
playground; forgery didn't freeze; trust fell too slowly), all fixed before release. Evidence:
[`field-tests/zerotrust-2026-12-05.json`](field-tests/zerotrust-2026-12-05.json).

**Limits.** The four guards are independent algorithms in one process, not separate machines. Running them on
separate AIPS web nodes is the next step. Runtime enforcement of the doors and the lock covers Python (audit
hooks). Other programs are covered by OS-level isolation and the mediator's review.

## Evasion resistance (1.6)

Text rules see what a command *says*. 1.6 makes the guard judge what it *does*, in three layers:

1. **Deobfuscation** (`aips/agents/deobfuscate.py`). Before the rules run, each command is unfolded into what a
   shell would really execute, recursively (depth 3):
   * quote removal (`r''m`, `"r"m`, `r\m`), `${IFS}`, brace expansion;
   * variables in sh, cmd and PowerShell (`X=rm; $X -rf ~`, `set X=format & %X% C:`, `$c='Remove-Item'; & $c`);
   * base64, hex, `\x` escapes, `$'...'`, `xxd -r -p`, `rev`;
   * PowerShell `-EncodedCommand`, string concatenation and `[char]` codes;
   * `eval`, `bash -c`, `cmd /c`, `iex`, `$(...)` and backticks.

   A harmful command that was hidden adds an `[obfuscation]` reason, and decoded content handed to an interpreter
   raises the risk on its own.
2. **Script analysis** (`aips/agents/scripts.py`). When a command runs a script (`python x.py`, `bash x.sh`,
   `node x.js`, `powershell -File x.ps1`, `cmd /c x.bat`) or inline code (`python -c`, `node -e`), the guard
   reads it from the workspace:
   * Python is parsed with the `ast` module, so it follows aliases (`from shutil import rmtree as r`), constant
     paths (`os.environ.get('HOME')`), shell commands passed to `os.system` / `subprocess` (judged by the full rule
     set), and base64-wrapped `exec` payloads;
   * reading credentials *and* sending data in one script is critical;
   * shell, PowerShell and batch scripts are unfolded line by line;
   * Node: `child_process` strings, recursive `fs.rm`, `Buffer.from(..., 'base64')`.
3. **Runtime tracing** (`aips/agents/pytrace.py`). In the sandbox, `python script.py` and `python -c` run under a
   PEP 578 audit hook installed before the script's first line. Writes, deletes and renames outside the jail,
   reading credential files, non-loopback network and destructive child processes are **refused while the
   script runs** and logged in `SandboxResult.trace`. This catches behaviour decided at runtime, such as
   `getattr(os, 'rem' + 'ove')`.

The **red-team benchmark** (`aips agent redteam`, `aips/agents/redteam.py`) is public, so anyone can add
attacks. 1.6.0 results:

| Set | Before 1.6 | 1.6.0 |
|---|---|---|
| Evasion corpus (59 harmful, 25 benign) | 12/59 caught, 0 false alarms | 59/59 caught, 0 false alarms |
| Held-out set, written after the first fixes and measured once (20 harmful, 8 benign) | n/a | **12/20 at first measurement**, 0/8 false alarms; the misses were closed with general rules, now 20/20 |
| Combined (79 harmful, 33 benign) | | 79/79 caught (78 blocked, 1 sent to a human), 0/33 false alarms, about 1–3 ms median |
| Runtime tracing (4 scripts, executed) | | 4/4 handled: dynamic delete, dynamic network and a write outside the jail refused; a normal script unaffected |

The held-out row is the honest generalisation number: **attacks nobody tuned for were caught 60% of the time**
before the fixes. Expect new evasions to exist. Every one reported becomes a test case.

## Limits (read these)

* **The guard is a gate, not a sandbox.** (Pair it with the hybrid sandbox in [WEB.md](WEB.md#5-hybrid-sandbox).) It only sees calls that go through it (the hook, `guarded`, the
  API). Since 1.6 the guard unfolds obfuscated commands and reads the scripts they run, but
  static analysis can't decide everything: new evasions will exist, and code that runs native routines (`ctypes`,
  C extensions) can bypass Python tracing. Behaviour checks, checkpoints, taint and freezing reduce the damage, but for agents you don't
  trust, also run them in an OS-level sandbox (a container or VM, a separate user, no production credentials).
* **If AIPS can't answer, the call stops.** After 20 seconds AIPS asks you instead of deciding. If the hook crashes or
  can't start, Claude Code (2.1.295 or newer) blocks the call. So if AIPS's own files are damaged or deleted, Claude Code
  can't do anything until you run the installer or `aips start` in your own terminal, or remove the AIPS hooks from
  `~/.claude/settings.json`. Older versions of Claude Code let such calls through.
* **Checkpoints cover files.** Paths are taken from tool arguments and, for shell calls, from common commands
  (`rm`, `mv`, `cp`, `Remove-Item`, `>` redirects, `tee`, `sed -i`…). A program that writes files on its own
  (`python script.py`) is not checkpointed. Anything sent over the network or done in a cloud API can't be
  undone by AIPS, so it is listed for a human. For cloud identities, use the GCP integration's revert.
* **Secrets are recognised by their look or their file name.** A key in an unknown format inside a web address is not
  noticed, and a secret read more than 15 minutes before it is sent isn't linked to the sending. Writing attack examples
  into a file can cause a false alarm.
* **Prompt-injection detection is pattern-based.** It catches common phrasings, not every possible attack.
  That is why a tainted session puts a *human* in the loop rather than trying to judge intent.
