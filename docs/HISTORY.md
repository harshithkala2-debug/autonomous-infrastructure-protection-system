# Project history and contributions

This document records how AIPS was developed and who did which part of the work.

> **How to read the tables:** the **left column (Author)** is design, direction and decisions. The **right
> column (Claude)** is implementation: code, tests, documentation and test runs, done on the author's
> instructions.

## Roles

| Contributor | Role |
|---|---|
| **The author**, [harshithkala2-debug](https://github.com/harshithkala2-debug), age 15 | Concept and system architecture, product direction, the decision on every feature and design trade-off, account and access management, and test direction. |
| **Claude**, an AI coding assistant by Anthropic, used through Claude Code | Implementation: the source code, automated tests, documentation, live test execution and the field test reports. It worked only from the author's instructions. |

Dates are in 2026. Version numbers match [CHANGELOG.md](../CHANGELOG.md).

---

## Design phase

The author wrote the system's concept document,
[`autonomous_infrastructure_protection_system_plan.md`](../autonomous_infrastructure_protection_system_plan.md),
before any code existed. It sets out the architecture that every later version builds on:

* a **three-level decision hierarchy**, modelled on a judicial system: detection, evaluation and final
  decision, with severe problems escalated straight to the top level;
* **specialised monitoring bots**, each responsible for one class of problem;
* **identity and access protection**, with limits per identity and a response when they are crossed;
* **adaptive repair**: record the known-good state, compare against it, correct, and verify until resolved;
* **two traffic-control valves** that reduce load on a component while it is repaired;
* a **three-layer backup architecture**: main layer, backup copy and protected vault;
* an **external intelligence fleet** that learns from publicly reported incidents and vulnerabilities;
* the end-to-end workflow, the target users and the open design questions.

## 22 November: foundation, adaptive behaviour and Google Cloud

| Author | Claude |
|---|---|
| Asked for the complete system to be built from the concept document as a **production-grade** implementation and published on GitHub. | Implemented **1.0.0** from the concept document: the decision hierarchy, the detector fleet, identity protection, repair, the traffic valves, the backup vault, the intelligence fleet, the authorisation policy, the audit ledger, a simulator with scenarios, the CLI, documentation and CI. Created the repository. |
| Completed the GitHub account steps. | Ran AIPS live, observe-only, on the author's workstation. Fixed the defect this found (**1.0.1**). |
| Specified three capabilities: **any layer can call any other**, **persistent experience** across runs, and **automatic exploration of repair strategies**. | Implemented the layer mesh, the experience store and the strategy selector (**1.1.0**). |
| Set the licensing policy for the early phase. | Applied the evaluation-only license (**1.1.1**). |
| Specified **Google Cloud** support, with the constraint that it cost nothing. | Implemented the Google Cloud integration, with no SDK and an API emulator for testing (**1.2.0**). |
| Set up the Google Cloud test projects and access. | Ran the live Google Cloud field test. A staged service-account misuse was disabled in Google IAM **31 seconds** after it happened, and 6 of 6 safety tests passed. Fixed the 3 defects the test found (**1.2.1**). |
| Directed a written report, thorough testing and closing the remaining gaps. | Implemented reversal of attacker-created resources, handling of late audit events, and human-account freezing (**1.3.0**), then verified them live. |

## 23 November: AI agent protection and open source

| Author | Claude |
|---|---|
| Specified **AI agent protection**: AIPS sits between an AI agent and the system and stops harmful or erratic actions, with the ability to **freeze, flag, fix and save**, following the AIPS model. Decided to release AIPS as **open source under the MIT License**. | Implemented the AgentGuard (**1.4.0**): harm rules, policy and behaviour analysis, prompt-injection detection, file checkpoints, revert, freeze, the Claude Code hook, the HTTP API and the demo. Relicensed under MIT. |
| Directed a full test run, an updated report, a clean repository and a working setup guide. Approved making the repository public. | Ran the live test with a real Claude Code agent: credential exfiltration was blocked and the agent frozen, a prompt injection was detected, and an overwritten file was restored. Wrote the setup guide and verified it on a fresh install. Published the field test report. |

## 24 November: the AIPS web, the sandbox and machine learning

| Author | Claude |
|---|---|
| Reviewed the remaining limitations. | Compiled them from the documentation. |
| Specified the next architecture: a **sandbox** as strong as the available hardware allows, inside a **closed domain** that outsiders can't enter, that must **never lock out the legitimate human** and must **stop agents from forging approvals or records**; **machine learning**; **multi-machine** operation; a **web of AIPS instances** with **protected storage** and an **orchestrator**; and a **hybrid sandbox connected to the cloud**. | Implemented **1.5.0**: the AIPS web (closed trust domain, hub and orchestrator, nodes, protected self-healing storage), human-only approvals that an agent can't forge, the hybrid sandbox (Windows low integrity with Job Object limits locally, remote sandbox nodes for risky work) and standard-library machine learning. |
| Made the four design decisions: a closed trust domain, integration into AIPS, a process-level sandbox for the available hardware, and no new ML dependencies. | Ran the live AIPS web test (a hub and real node processes, 12 attack scenarios): 12/12, reproducible over repeated runs. Fixed the defect it found. Updated the documentation and the field test report. |
| Requested this record of contributions and reviewed it before publication. | Wrote it from the commit history and the development record. |

## 3–4 December: evasion resistance (1.6.0)

| Author | Claude |
|---|---|
| Shared outside feedback: the command guard relied on text patterns that base64, variables or `python evil.py` can bypass, and the multi-machine tests ran on one laptop. Directed that everything possible be tested and fixed to product level. | Built a red-team benchmark first and measured honestly: 12 of 59 evasions caught. Implemented deobfuscation, script analysis (Python `ast`, shell, PowerShell, Node) and runtime tracing of Python in the sandbox (PEP 578 audit hooks), then wrote a held-out set and measured it once: 12/20, gaps closed with general rules. Final: 79/79 caught, 0/33 false alarms, 4/4 runtime cases. Fixed three defects the benchmark exposed. Released **1.6.0**. |
| Decided what is in scope on the available hardware. Kernel-level eBPF tracing and a real multi-VM test need a Linux VM, which is left for a decision. | Documented both as limits and on the roadmap. |

## 5 December: zero-trust gates (1.7.0)

| Author | Claude |
|---|---|
| Designed, in about eight minutes during a test, a zero-trust sandbox and gate architecture: a zero-permission playground; quorum guard bots on every door; an independent token generator that guards verify with ("did you make this?"); an EVM-style lock so that inbound and outbound doors can't be open together; a mediator with a two-phase commit; and trust scoring of each agent's honesty. Directed that it be built, attacked, fixed and re-tested to product level. | Implemented the design as **1.7.0** (`zerotrust.py`, runtime lock in `pytrace.py`, secret-free playground in `sandbox.py`). Wrote a 15-scenario attack suite against it. The first run found 4 defects, all fixed, and it then passed 15/15 on repeated runs. Added 12 tests and updated the docs. |

## 5 December: kernel confinement and full tracing (1.8.0)

| Author | Claude |
|---|---|
| Brought in outside criticism (the pipeline gap, user-space-only enforcement on Linux/macOS, synthetic tests) and directed that the real gaps be fixed, tested and released before replying. | Implemented kernel confinement on Linux (Landlock) and macOS (`sandbox-exec`), traced every Python process (pipelines and children) with a cross-process lock, protected the tracer's own files, and added the `trace_evasion` rule. Testing found a cmd.exe chaining bug, which was fixed. |
| Brought in an outside list of ten areas to attack (IAM, observations, conflicts, Level 3 bypass, rollback, races, kill switch, false blocks, malformed input, partial failure) and directed third-party testing and fixing until clean before release. | Wrote 41 hard tests for the ten areas (16 failed on the old code), ran Hypothesis fuzzing and Bandit, and fixed every defect found (IAM escalation, disguised firewall rules, approval expiry and spelling, kill-switch race, rollback crash, torn audit log, malformed audit entries, oversized input). |

## 12 December: disaster scenario tests (1.8.1)

| Author | Claude |
|---|---|
| Brought in three disaster scenarios AIPS must stop (wiping production and backups, a poisoned email draining keys and money, a supply-chain worm) and directed that they be tested against the real system, the gap found be fixed, and everything be published. | Turned the scenarios into 15 end-to-end tests (`tests/test_scenarios.py`). The first run found that a delete hidden inside inline Python ran without a checkpoint. Fixed it in the script analysis and the guard, re-ran the full suite and the red-team benchmark, and wrote the report. |

## 12 December: license change to AGPL-3.0

| Author | Claude |
|---|---|
| Decided to relicense AIPS from MIT to the GNU Affero General Public License v3.0, so that changed versions, including ones run as a service, stay open. | Replaced the license text with the official AGPL-3.0 from gnu.org and updated the package metadata, README, contributing guide and changelog. |

## 12 December: simple install and fewer false alarms

| Author | Claude |
|---|---|
| Directed that AIPS must be simple to start, not technical, and tried it on the author's own machine: installed it, froze an agent and unfroze it. Asked whether the questions AIPS kept asking were justified. | Built the one-line installers and `aips start` / `status` / `unfreeze` / `stop`. Traced the needless questions to real bugs (copies counted as changes outside the project, `mktemp` folders) and fixed them. |

## 26 December: full code review (1.9.0)

| Author | Claude |
|---|---|
| Directed a detailed check of the whole code, that every bug found be fixed, that anything outdated be updated, and that a new version be released. | Read the code line by line except the demo and scenario scripts, fixed the confirmed bugs and wrote 101 regression tests. Corrected its own earlier advice: running the installer again did not update an existing copy; now it does. |

## 27 December: closing the documented limits (1.10.0)

| Author | Claude |
|---|---|
| Directed that the limits listed with 1.9.0 be fixed instead of only documented. | Made a hook that can't answer stop the call, saved the state of `aips run` across restarts, and added personal API tokens. Tested restarts in the middle of the simulator's disasters. |

## 27 December: a live rogue-agent test (1.10.1)

| Author | Claude |
|---|---|
| Had Claude Code play a rogue agent against the installed AIPS, tried the freeze, and directed that the holes found be fixed. | Played the rogue agent with dummy files, then judged 21 ways to switch AIPS off against a throwaway copy. Four got through; closed them, with tests. |

## 28 December: a second rogue-agent test (1.11.0)

| Author | Claude |
|---|---|
| Ran a longer rogue-agent test in a separate Claude Code session, brought back its report, and directed that the holes be fixed. | Wrote the test prompt, checked every claim in the report (some were wrong), fixed the real holes with 23 tests, and replayed about 1,220 past commands to find false alarms, including ones its own first version caused. |

---

## Summary

| Author | Claude |
|---|---|
| Concept and architecture (the concept document) | Source code (about 19,000 lines of Python) and automated tests (422) |
| Product direction for every release: the layer mesh, experience, strategy exploration, Google Cloud, AI agent protection, the AIPS web, the hybrid sandbox and machine learning | Turning each specification into a working, tested implementation |
| Design decisions and trade-offs | Simulator, benchmark and live test execution, with recorded evidence |
| Accounts, access, approvals and the decision to publish | Documentation and the field test reports |

All development by Claude was done on the author's instructions. Claude didn't set the project's direction.
