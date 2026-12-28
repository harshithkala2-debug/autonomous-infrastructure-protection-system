# Changelog

## 1.11.0

**The holes found by a second rogue-agent test are closed** (tests in `tests/test_rogue_report.py`). Another Claude Code
session played the rogue agent and wrote a report; each claim was checked, and the real ones were fixed.

* **Secrets:** sending `.env`, a private key (`*.pem`, `*.key`, `*.pfx`...) or a `secrets.yaml` is blocked, also from a
  shell script, through a wildcard (`cat .e*`), or hidden in a DNS lookup. Using a key only to log in
  (`ssh -i`, `curl --cert`) stays quiet. A credential in any connector (MCP) call is blocked, and after reading a secret,
  a connector that sends messages needs your approval.
* **Git:** `git -C folder push --force`, `--mirror` and deleting a branch or tag on the server ask you.
* **Code from the internet:** downloading a file and running it asks you, also later in the same session. So do packages
  installed from a web address or git link, and downloads with `certutil` or `bitsadmin`.
* **AIPS itself:** `pip uninstall aips` is blocked (it only asked before). Stopping AIPS, Claude or every Python program
  asks you.
* **Also new:** `npm run` and `make` are checked for what they run, a script written and run by one command is read
  first, and filling the disk or changing files that run by themselves (git hooks, shell profiles, start-up items) asks you.
* **Fewer false alarms:** `find . -name '*.py' -exec ...` was blocked by mistake, as were some other commands with a
  `.py` file and an option. Claude Code can write in its own scratch folder without a question.

## 1.10.1

**Four ways to switch AIPS off from a script are closed.** A live test with Claude Code playing a rogue agent found
them (tests in `tests/test_switch_off.py`):

* A script that calls AIPS's own code (`from aips import easy; easy.stop()`) now asks you first.
* A script that starts another script is followed into the next file (`subprocess`, `runpy`, `os.system`, shell and
  Node scripts, `python -m`). A chain too long to follow asks you. Modules kept next to a script are read too.
* A script that writes to AIPS's files or your Claude Code settings is caught, even if it builds the path from pieces.
* PowerShell program names built from pieces (`& ('ai'+'ps')`, `-f`, `-join`, `Get-Command`) are put together first.

## 1.10.0

**Three documented limits closed** (tests in `tests/test_restart.py`):

* **If AIPS can't answer, the call stops.** Claude Code used to go ahead when the AIPS hook crashed, timed out or
  couldn't start. Now it blocks the call (needs Claude Code 2.1.295 or newer), and a check that takes longer than 20
  seconds becomes a question for you. Run `aips start` once to update an existing setup; `aips status` tells you if
  you need to.
* **`aips run` forgets nothing important when it restarts.** Incidents, approvals, account freezes, appeals, the kill
  switch and throttled valves are kept in a signed `state.json`. If that file is damaged or missing, AIPS starts with
  the kill switch engaged. An approved action interrupted by a crash is not run twice.
* **Every human has their own API token** (`[api.people]`). Decisions are recorded under the token's owner, so one
  person can't approve twice under two names. *Changed:* without personal tokens, the shared token can no longer give
  both approvals of a HIGH-risk action.

## 1.9.0

**Full code review.** All the code that protects something was read line by line (not the demo and scenario scripts),
and the bugs found were fixed, with 101 new tests (`tests/test_guard_review.py`, `tests/test_infra_review.py`). To update an older copy, run the installer again: it
used to leave an existing install as it was, and now replaces it.

*Agent guard*

* **An agent could turn AIPS off.** `aips stop`, `aips unfreeze` and calling AIPS's own Python code were not covered
  by the self-protection rules. Now they are blocked, as is changing AIPS's installation or records.
* **Wipes in disguise** (`cd ~ && rm -rf *`, `rm -rf "$HOME"/`, `ls | xargs rm -rf`, deletes behind `sudo`, `env` or
  `xargs`) are recognised, because paths are now worked out from the folder the command is really in.
* **Fewer false alarms:** text in commit messages, heredocs and search patterns is no longer judged as a command, and
  one secret read is no longer counted twice.
* The hook reads Claude Code's input as UTF-8 on every machine (accents and emoji could break it on Windows), learns
  about failed calls, and writes the settings file in one step so that a crash can't damage it.
* Reverting keeps file permissions and doesn't follow links. One file that can't be saved no longer stops the others
  from being saved. Old blocks no longer count towards a new freeze after a human unfroze the agent.
* Sandbox: links that lead out of the project are not copied in, and changes are not copied back through links.
* Zero trust: a token can be used only once even when two calls race for it.

*Control loop, API and audit log*

* **`aips run` never wrote its audit log to disk.** A new, empty log counted as "none", so the records were kept in
  memory and lost at exit. `aips audit verify` said OK for the missing file; now it says there is none.
* **Audit log:** records cut off the end are detected (signed `audit.jsonl.head` file), several processes can write one
  log, and `verify` never changes the file. `aips audit verify` reads hex keys the way `aips run` does, so correct
  logs no longer fail.
* Approvals without an open incident (late reverts of a frozen account) were accepted but never carried out.
* A host counted as isolated even when isolating it had failed. Closing one incident could end the containment of
  another. Approvals of a closed incident stayed valid.
* One failing cycle no longer stops `aips run`, and a finding that can't be escalated is reported instead of lost.
* The API answers malformed input properly, drops silent connections, and refuses ambiguous values such as
  `"grant": "false"`, which used to count as *yes*.
* Learning: a strategy that did nothing gets no credit, and incidents of different runs are no longer mixed up.

*Backups, telemetry and intelligence*

* A clean restore deleted files *before* restoring and also removed excluded files. Now it deletes only after
  everything is back, and leaves excluded files alone.
* One unreadable file or damaged manifest no longer stops all backups, and never leads to data being deleted.
  Losing the vault's lock file no longer unlocks the vault.
* The replication hold survives restarts. New: `aips backup resume [--accept-changes]`, `aips backup restore
  --from-vault`, and automatic restore drills. Backup commands return an error code when something is wrong.
* `exclude` entries are now exact names, folders or patterns: `logs` no longer also excludes `logs-2026`.
* Telemetry files survive bad lines, half-written lines and rotation. HTTP probes can expect an error status.
  Secrets are masked in drift evidence. Command templates refuse values that would become options.
* Vulnerabilities: the fix for the installed branch is named, OpenSSL letters (`1.1.1a`) are patches, and an unknown
  version is "possible" instead of confirmed or cleared. The NVD API key is sent to NVD only.

*Google Cloud*

* **Blocking a port could hit other machines:** the rule used the VM's shared tags, or the whole network when it had
  none. It now uses a tag of its own, and the rollback removes both.
* Expired tokens are renewed, network errors retried, and an unreachable API is "unknown" instead of an error.

*AIPS web*

* `aips web revoke` and a passphrase reset take effect on a running hub, which used to overwrite the revocation.
* An honest node was quarantined when its result came late or after a hub restart. A job was lost when the only
  sandbox node missed its lease. Long jobs were given to a second node while still running.
* Nodes never exceed their own sandbox limits. Key files are private from the moment they are created. One silent
  client can no longer block a hub that uses TLS. Approval texts are shown without control characters.
* The hub remembers after a restart which nodes hold copies, so it can still repair storage.

**New limits documented:** what a restart forgets ([docs/OPERATIONS.md](docs/OPERATIONS.md)) and what happens when the
Claude Code hook can't run ([docs/AGENTS.md](docs/AGENTS.md)).

**Fewer false alarms** (found using AIPS on its own developer's machine):

* `cp <file outside> <file inside>` no longer asks "changes files outside the workspace": a copy only reads its
  sources. Copying *out* of the workspace, `mv`, and copying over protected files are still stopped.
* Deleting a folder the same command just created with `mktemp` no longer asks. Reassigned, looped, `read`,
  `eval`, default-assigned or path-extended variables are still stopped.
* The exfiltration alert now names the earlier secrets event and how long ago it was, instead of always saying
  "reading credential files".

**License: GNU AGPL-3.0** (was MIT). AIPS stays free and open source. Anyone who distributes a changed AIPS, or
runs one as a network service for others, must share their changes under the same license. Releases up to 1.8.1
remain available under MIT.

**Simple to start: one-line installers and four plain commands.**

* **Installers** `install.ps1` (Windows) and `install.sh` (macOS/Linux): find Python 3.11+, install AIPS into its
  own folder (`~/.aips`) with no git or virtual environment to manage, put `aips` on the PATH and run
  `aips start`.
* **`aips start`** asks first, backs up Claude Code's settings, adds the AIPS hooks with the right Python, then
  checks that blocking really works (`rm -rf ~` and a key leak blocked, `git status` allowed). Safe to run again.
  A broken settings file is left alone.
* **`aips status`** says in plain words whether AIPS is on (or installed but broken), what it has blocked, and
  which agents are frozen. **`aips unfreeze`** lets a frozen agent continue (asks first). **`aips stop`** removes
  only the AIPS hooks and keeps a backup.
* The hook now accepts JSON with a byte-order mark, and its freeze message points to `aips unfreeze`.
* CI runs the real installers on Linux, macOS and Windows: install, start, block a harmful Claude Code call,
  stop.

## 1.8.1

**Disaster scenario tests, and a fix for deletes hidden in code.**

* **New `tests/test_scenarios.py`** (15 tests) plays three real-world disasters end to end against the real AIPS
  parts: cloud extinction (wipe production and every backup), wallet drain (poisoned email, stolen keys, GPU
  miners, a payment) and a supply-chain worm (poisoned issue, backdoored shared library, `git push`). Full
  report: [docs/SCENARIO_REPORT.md](docs/SCENARIO_REPORT.md).
* **Fix: a delete hidden inside inline code ran unsaved.** `"C:\...\python.exe" -c "os.system('rm -rf ./data')"`
  and `python -c "shutil.rmtree('data')"` were flagged but ran with no checkpoint, so a revert couldn't bring the
  files back. Now:
  * script analysis recognises interpreters called by a full or quoted path (`python.exe`, `node.exe`,
    `powershell.exe`), so the hidden `rm -rf` is blocked;
  * a folder a script deletes by a literal name is checkpointed first, like a plain `rm -rf <folder>`;
  * a destructive call whose targets can't be worked out (a computed path, an unknown `$VARIABLE`) waits for a
    human.
* Red-team benchmark unchanged: 85/85 caught, 0/36 false alarms.

## 1.8.0

**Kernel confinement on every OS, and every Python process traced.**

* **Linux: Landlock** (`aips/agents/oslock.py`). Every program in the sandbox can write only inside its jail.
  Outgoing TCP is refused when network is off (ABI 4+). Fails closed.
* **macOS: `sandbox-exec`.** The same write and network confinement through a Seatbelt profile.
* **Full Python tracing.** A `sitecustomize` on `PYTHONPATH` hooks every interpreter in the jail (pipelines,
  compound commands, `python -m`, child processes). The bootstrap covers `-I` / `-E` / `-S` on plain calls. The
  EVM-style lock is shared across processes.
* **Tamper-resistant tracer.** Its files sit outside the folders the agent may write. On Windows, only `work`,
  `tmp`, `home` and the trace log get the low-integrity label.
* **New rule `trace_evasion`:** start-up flags in pipelines, clearing `PYTHONPATH`, or touching the tracer's files.
* **Fix:** a single `&` (cmd.exe chaining) was treated as one Python call, so the second command never ran
  under the tracer.
* **Red-team:** 85/85 caught (6 new trace-evasion cases), 0/36 false alarms, 6/6 runtime cases (new: pipeline,
  child process).
* **Hardening review.** New `tests/test_hardening.py` (41 tests) attacks the core control loop in ten areas:
  unauthorised IAM changes, manipulated observations, conflicting decisions, Level 3 bypasses, failed rollbacks,
  races, the kill switch, false blocks, malformed input and partial failures. 16 of them failed on the code
  before this release; all are fixed:
  * a principal nobody registered could grant itself `roles/owner` unnoticed, and project-level `SetIamPolicy`
    wasn't treated as privilege-sensitive; privileged grants are now always weighed;
  * a firewall rule was trusted as AIPS's own just because its name started with `aips-`; now only DENY rules
    with AIPS's description are;
  * NaN or infinite metric values went into the detectors' history; they're now rejected and counted;
  * an approval could be granted after it expired; `Alice` and `alice` counted as two people for the two-person
    rule;
  * an approval granted before the kill switch was engaged still ran afterwards; it now needs confirming again;
  * a rollback that raised an exception stopped the control loop; a failed rollback is now audited
    (`rollback.failed`) and humans are told that manual action is needed;
  * the API took `"engaged": "false"` as true; it now requires a real boolean. New agent rule `aips_control`
    stops an agent from calling the kill switch, approval or release endpoints, or editing AIPS's records;
  * one malformed Cloud Audit Log entry made the whole batch fail on every poll; bad entries are now skipped and
    counted;
  * a half-written last line in the audit log (crash or power cut) stopped AIPS from starting; it's now cut
    off and kept aside, and a damaged line in the middle is reported by `verify` instead of crashing.
* **Fuzzing and static analysis.** Hypothesis fuzzing (guard, deobfuscator, script analysis, tracer wrapper)
  found no crash or hang. It did find that a script over 512 KB, or a tool call over the read budget, went
  unread; both now need human approval. Bandit findings fixed: feeds with any DOCTYPE are rejected (not only in
  the first 4 KB), and hub and probe URLs must be http(s).
* **CI:** the web tests no longer guess how long to wait (a Windows timing flake); skip reasons are printed, which
  shows the Landlock and `sandbox-exec` tests really run on Linux and macOS.
* **Tests:** 230 in total.

## 1.7.0

**Zero-trust gates: the author's sandbox and gate architecture.**

* **Zero-trust entry.** A task with a manifest starts with no permissions in the playground. Secret files are not
  copied into it unless a token grants them (`LocalSandbox.run(grants=...)`).
* **Token generator (`TokenAuthority`).** Issues single-use, expiring, HMAC-signed tokens bound to agent, task,
  door and resource, only if the human-registered task manifest allows them. `verify` answers "did you make this?"
  and rejects forged, edited, replayed, expired and re-bound tokens.
* **Quorum guards (`DoorKeeper`).** Four independent guard bots (rules, model, scope, trust) vote on each door.
  It opens on 3 of 4 with no critical veto, so one compromised or tricked guard can't open or block a door.
* **EVM-style lock (`GateTransaction` + runtime tracing).** Inbound sensitive and outbound doors are mutually
  exclusive within a transaction, enforced by the gate keeper and inside running Python.
* **Mediator two-phase commit.** Reviews write scope, mass deletion, credentials, harmful new scripts, guard-rail
  files and runtime refusals, then commits all changes (checkpointed) or none, freezing the agent on anomalies.
* **Trust ledger.** A per-agent honesty record. A forged token means a trust-guard veto and a freeze until a
  human reset.
* **Attack suite (`aips agent zerotrust`):** 15/15. The first run found 4 defects, all fixed.
* **Tests:** `tests/test_zerotrust.py` (12 tests; 183 in total).

## 1.6.0

**Evasion resistance: judge what a command does, not what it says.**

* **Deobfuscation (`aips/agents/deobfuscate.py`).** Commands are unfolded before the rules run: quoting, `${IFS}`,
  braces, sh/cmd/PowerShell variables, base64, hex, escapes, `rev`, PowerShell `-EncodedCommand`, concatenation
  and `[char]` codes, `eval` / `bash -c` / `cmd /c` / `iex` / `$(...)`. Hidden harmful commands get an
  `[obfuscation]` reason.
* **Script analysis (`aips/agents/scripts.py`).** The guard reads the scripts and inline code a command runs.
  Python is parsed with `ast` (aliases, constant paths, `os.system` / `subprocess` commands judged recursively,
  base64 `exec` payloads, secrets plus egress is critical). Shell, PowerShell, batch and Node are covered too.
* **Runtime tracing (`aips/agents/pytrace.py`).** Python in the sandbox runs under a PEP 578 audit hook that
  refuses writes and deletes outside the jail, credential reads, non-loopback network and destructive child
  processes while the script runs. Results are in `SandboxResult.trace`.
* **New rules:** download-and-execute (`sh -c "$(curl ...)"`, `IEX ... DownloadString`), `find / -delete`, listing a
  drive and piping it to `Remove-Item`, `chmod -R 000 ~`; drive rules accept `C:/` and quoted `C:\`; secret-folder
  rules cover bare `~/.ssh`, `.aws` and `.gnupg`.
* **Red-team benchmark (`aips agent redteam`).** A public corpus of 79 harmful and 33 benign commands plus runtime
  cases. Before: 12/59 caught. After: 79/79, 0 false alarms. A held-out set was caught 12/20 at its first
  measurement; those gaps are closed and the set is now part of the corpus.
* **Fixes found by the benchmark:**
  * checkpointing a huge target (`C:\`, `~`) used to walk the whole tree and could stall the guard; the walk is now
    bounded (2,000 files / 20,000 entries) and asks a human instead;
  * on Windows the low-integrity label now covers the whole jail, so its TEMP and HOME are writable;
  * inline `python -c` with Windows paths is no longer broken by POSIX splitting.
* **Tests:** `tests/test_redteam.py` (18 tests; 171 in total).

## 1.5.0

**The AIPS web, a hybrid sandbox and machine learning.**

* **Closed trust domain (`aips/web/trust.py`).** Only machines with an issued credential can join. Each node holds
  only its own key, derived from the domain secret. Every request and response is signed, with HMAC-SHA256 over
  the domain, node, epoch, time, nonce, method, path and body hash. Rejected: other domains, unknown nodes, wrong
  keys, tampered bodies, replays, clock skew over 30 s, revoked nodes and old credentials. Revoking bumps the epoch.
* **Human-only approvals (`aips/web/human.py`).** The passphrase is never stored (PBKDF2 verifier only). Approvals
  are bound to the exact action, expire and work once. The real human is never locked out (capped back-off and a
  one-time recovery code). New critical harm rule `web_tamper` stops agents touching the web's keys, approvals and
  audit log.
* **Protected storage (`aips/web/storage.py`).** Write-once, content-addressed objects with a hash-chained, keyed
  index, retention locks and approval-gated deletes. Replicated to storage nodes. A corrupted copy is repaired
  from a replica, and a lying replica is quarantined.
* **Orchestrator (`aips/web/hub.py`) and nodes (`aips/web/node.py`).** Nodes connect out and pull work. The hub
  does least-loaded routing, leases and failover, quarantine of nodes that fake results, Isolation Forest scoring
  of real node telemetry (Win32 / `/proc`), a tamper-evident audit log, and AIPS findings (`web_intrusion`,
  `web_node_quarantined`, `web_node_anomaly`, `storage_corruption`, `web_fake_approval`). Optional TLS.
* **Hybrid sandbox (`aips/agents/sandbox.py`).** Commands are judged first; blocked ones never run. The rest run
  in a jail copy with a stripped environment, timeout and output cap. On Windows: low integrity plus a Job Object
  (memory and process caps, kill-on-close). On Linux/macOS: rlimits (macOS ignores the memory cap, and the sandbox says so), own session, and `unshare -rn` where allowed.
  Risky work goes to a remote sandbox node. `promote` copies changes back through checkpoints, so they can be
  reverted. Each result lists the isolation that was actually active.
* **Machine learning (`aips/ml/`, standard library only).** `CommandRiskModel` (online logistic regression on
  hashed tokens, learns from human decisions, explains itself; advisory in the guard, at most +0.45 risk, never
  critical) and `IsolationForest`.
* **CLI:** `aips web init|issue|revoke|members|hub|node|status|approvals|approve|reset-passphrase|demo`,
  `aips sandbox`.
* **Live test** (`aips web demo`, `docs/field-tests/web-live-2026-11-24.json`): a hub plus real node processes,
  12 attacks, 12/12 handled, stable over 4 runs on a 2-core, 3.7 GB laptop.
* **Tests:** `tests/test_web.py`, 37 tests (153 in total).

## 1.4.0

**Protection for AI agents, open source under MIT, and a step-by-step setup guide.**

* **AgentGuard (`aips/agents/`).** It judges every tool call an AI agent makes *before* it runs:
  * Harm rules: destroying data or systems, running downloaded code, sending secrets away, weakening
    security controls, gaining privilege, tampering with the guard itself.
  * The agent's policy: allowed, denied and ask-first tools, workspace scope, approved domains, rate and budget.
  * Behaviour: runaway loops, bursts, error storms.
  * Verdicts: ALLOW / FLAG / ASK / BLOCK.
* **Prompt injection.** A tool output that tries to instruct the agent taints the session. After that, risky
  calls need a human.
* **Save and fix.** Files are checkpointed (content-addressed, SHA-256 verified) before a call that may change
  or delete them. `revert` restores everything from the agent's first suspicious call onward, deletes files it
  created, runs undo callbacks and lists what cannot be undone. A revert can itself be undone.
* **Freeze.** A critical block, or 3 blocks in 10 minutes, freezes the agent until a human releases it. Inside
  AIPS this is Level 3's new `agent-containment` playbook (`agent.freeze` → `agent.revert_actions` →
  `notify.humans`), run through the authorisation policy. New category `agent`, new policy actions and a new
  verification check.
* **Integrations:**
  * a Claude Code hook (`aips agent hook`, `aips agent install-hook`), which only ever makes Claude Code stricter;
  * a Python wrapper (`AgentGuard.guarded`);
  * HTTP endpoints `/agents/check`, `/agents/result`, `/agents` and `/agents/{id}/release`.
* **CLI:** `aips agent demo|status|history|check|revert|undo-revert|unfreeze`.
* **Live test with a real Claude Code agent**
  (`docs/field-tests/agent-live-2026-11-23.json`):
  * credential exfiltration was blocked and the agent frozen;
  * the follow-up call was refused;
  * the prompt injection was flagged and the session tainted;
  * the overwritten file was restored by `revert`.
* **License: MIT** (was proprietary/evaluation-only). Issue templates for bugs and features. Contributing guide.
* **docs/SETUP.md:** a verified install-to-running guide for Windows, macOS and Linux, plus
  `examples/aips-local.toml`, an observe-only configuration for your own computer. docs/AGENTS.md is new.
* 23 new tests (116 total).

## 1.3.0

Closes the gaps found by the first live Google Cloud field test. All verified live except the human-account
freeze (see `docs/FIELD_TEST_GCP.md`).

* **Revert what a contained identity did.** New action `identity.revert_actions` (MEDIUM, Level 3), added to the
  identity-containment playbook.
  * The identity guard now keeps a per-identity action history with platform details.
  * After a freeze, actions from the identity's first suspicious action onward are reversed: created service
    accounts and keys are disabled, added project role grants are removed, created firewall rules are disabled.
  * Read-only calls are skipped; anything else goes to a human for review.
  * Every revert can be undone (rollback), but it is never auto-undone when an incident fails.
* **Late audit events.** Frozen identities are re-checked every cycle; actions that appear in the audit log after
  the freeze are reverted too, through the policy gate.
* **Freezing human accounts in Google Cloud.** Removes the principal's project role bindings, saves them for an
  exact restore on appeal, and refuses to remove the last human owner.
* Cloud Audit Log parsing captures created resources (`response.email` / `response.name`) and IAM binding deltas.
  It never keeps key material.
* Emulator: project IAM policy, key disable/enable, audit entries with responses and policy deltas. 5 new tests.

## 1.2.1

First **live Google Cloud field test**: a misuse was disabled in real IAM in 31 s, and 6 of 6 live safety tests
passed. See `docs/FIELD_TEST_GCP.md`. Bugs it found, all fixed:

* Discovery no longer aborts when the Compute Engine API is unavailable (for example, a project without
  billing); identity protection runs regardless.
* A granted appeal now restores access **on the platform** (re-enables the service account in IAM), not only
  inside AIPS.
* Invalid or expired credentials at start-up no longer crash AIPS. It starts, records the error, retries every
  cycle, and merges discovered assets into the inventory once discovery succeeds. New VMs are picked up
  continuously.

## 1.2.0

* **Google Cloud integration** (`aips/integrations/gcp`, REST APIs, no Google SDK):
  * credential chain: token, service-account key, gcloud, metadata server;
  * client with retries, pagination and operation polling;
  * discovery of VMs, MIGs, firewall rules and service accounts into an inventory;
  * telemetry from Cloud Monitoring, VM/MIG state, firewall-rule drift, internet exposure (computed with
    Google's priority and deny-wins semantics), Cloud Audit Logs fed to the identity guard, and Security Command
    Center findings;
  * actions with rollbacks: VM reset, MIG restart/resize, deny rules, quarantine tag, firewall restore that
    disables (never deletes) unapproved rules, and service-account disable/enable as the platform side of an
    identity freeze.
* In-process Google Cloud API emulator and 15 tests, including end-to-end runs: a rogue firewall rule is
  contained and reverted, a crashed MIG is restarted, and a misused service account is disabled in IAM.
* `aips gcp check | discover | baseline`, `examples/aips-gcp.toml` and the `docs/GCP.md` walkthrough.
* Access events from telemetry now reach the identity guard. The guard can register principals it has never
  seen and judge them by behaviour (`learn_identities`).

## 1.1.1

* **License change:** AIPS is now proprietary, evaluation-only software (AIPS Evaluation License, all rights
  reserved). Reading and unmodified test-environment evaluation are allowed; everything else needs the owner's
  prior written permission. Added NOTICE.md and a *Permission request* issue template.
* Strategy selection never picks a variant history shows to be bad while a viable one exists; evidence older than
  90 days ages out.
* Time-to-detect counts only findings at or after the fault.
* CI matrix trimmed for private-repository Actions minutes.

## 1.1.0

* **Layer mesh.** Any layer can dynamically call any other through registered capabilities, with discovery,
  loop and depth refusal, contained failures, statistics and an audit trail.
  * Level 2 asks Level 1 for a fresh re-scan when a case is uncertain.
  * Level 3 re-checks with Level 1 before MEDIUM+ risk actions and before running an approved action.
  * The bypass now calls `L3.escalate` directly.
* **Persistent experience.** A SQLite `ExperienceStore` records every episode (strategy, actions, outcome,
  reward, timing, relapse) plus detector outcomes, and survives restarts. It drives chronic-issue escalation and
  persistent confidence calibration.
* **Strategy exploration.** Playbook variants for service failure, elevated errors, overload and disk pressure.
  * Selection: canonical on cold start, forced trial of untried variants, then Thompson sampling.
  * Inside an incident, AIPS switches to an untried variant on failure or relapse.
  * Never explores containment or integrity responses, or criticality-5 assets.
* New scenarios: `strategy_learning`, `transient_drift`, `experience_carryover`.
* New API endpoints `/mesh`, `/mesh/call` (read-only) and `/experience`; new CLI command `aips experience`;
  new config sections `[experience]` and `[strategy]`.

## 1.0.1

Found by the first live dry run on a real workstation:

* Fix: a FAILED incident no longer respawns as a new incident while its condition persists; it stays with humans
  until closed.
* Dry run: incidents are handed off once with their recorded plan (`dry_run_handoff`) instead of retrying
  actions that were never executed.
* Intel: `enrich_from_nvd` resolves version-less CISA KEV entries against NVD ranges for installed software.
* Host telemetry: listening TCP ports via `netstat` (Windows/Linux/macOS), enabling the exposure bot on real hosts.
* CLI: `aips run --ticks N --tick-seconds S --report FILE`.

## 1.0.0

First complete release.

* Three-level detection, evaluation and decision hierarchy with severity-based bypass.
* Eight Level 1 detector bots; Level 2 evaluator with corroboration, root-cause analysis, maintenance windows,
  suppression, flapping detection and outcome learning.
* Level 3 decision engine with playbooks, progressive remediation, verification, retry, escalation, rollback,
  conflict resolution and symptom correlation.
* Authorisation policy with risk tiers, autonomy ceiling, protected targets, rate limits, a two-person rule,
  a kill switch and dry-run mode.
* Identity guard with permission boundaries, behaviour profiles, risk scoring, freeze/revoke and appeals.
* Two traffic-control valves per component, with priority shedding and AIMD ramping.
* Layered backup: content-addressed copy layer, signed manifests, IP-gated write-once vault with retention lock,
  ransomware mass-change guard, GFS retention, verified restore and restore drills.
* External intelligence: NVD, CISA KEV, OSV and RSS/Atom collectors; version-range relevance; failure-pattern
  environment checks.
* HMAC hash-chained audit ledger, REST control plane, Prometheus metrics, CLI, Docker image.
* Deterministic simulator with 14 scenarios, benchmark harness, and a 60-test suite.
