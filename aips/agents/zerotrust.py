"""Zero-trust gates for agent work (1.7.0). The architecture was designed by the author; see docs/AGENTS.md.

An untrusted agent task starts with **no permissions**. Everything it may do beyond its jail goes through a
*door*, and every door is held shut by four parts that must all cooperate:

1. **A task manifest** (written by a human or the orchestrator, never the agent) says which doors the task may
   ever open and for which resources (``network_out: ["api.github.com"]``, ``secret_read: ["config/.env"]``...).
2. **An independent token generator** issues a single-use, expiring token bound to (agent, task, door,
   resource) only if the manifest allows it. The agent cannot mint tokens: they are HMAC-signed with a key it
   never sees, and the generator keeps a registry, so every guard can ask "did you make this?".
3. **A quorum of four independent guard bots** votes on each door (rules, learned model, scope, trust). A door
   opens only with a valid token, at least ``quorum`` (default 3 of 4) votes in favour and no critical veto, so
   one compromised or tricked guard can neither open nor block a door by itself.
4. **An EVM-style mutual-exclusion lock**: within one transaction, inbound sensitive doors (reading secrets or
   data from outside the jail) and outbound doors (network, writing outside, starting processes) cannot both be
   used. Once one side has been used, the other side is locked until the transaction ends, so reading a secret
   and sending it away cannot happen together. The lock is enforced here *and* inside the running script by the
   runtime tracer.

Work runs in a staged playground (the sandbox's jail copy). A **mediator** then reviews the result and commits
it with a two-phase commit: every change is checked first, then all are applied, or none. Anything anomalous
freezes the agent and discards the playground. A **trust ledger** keeps each agent's honesty record (refused
token requests, forged or replayed tokens, mediator rejections, actions refused at runtime) and feeds the trust
guard; an agent whose trust falls too low is frozen.

Honest limits: the four guards are independent *algorithms* in one process, not separate machines; running them
on separate AIPS web nodes is the natural next step. Runtime enforcement of the lock covers Python (audit hooks);
other programs are covered by the OS-level sandbox and the mediator's review.
"""

from __future__ import annotations

import fnmatch
import hashlib
import hmac
import json
import secrets
import shutil
import threading
import time
import uuid
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable

from .guard import AgentGuard, ToolCall, Verdict
from .rules import match_rules, secret_hits
from .scripts import unfold

INBOUND = {"secret_read", "read_outside"}
OUTBOUND = {"network_out", "write_outside", "process"}
DOORS = INBOUND | OUTBOUND


class GateError(PermissionError):
    pass


# =============================================================================================== manifest + tokens
@dataclass
class TaskManifest:
    task_id: str
    agent_id: str
    purpose: str
    allow: dict[str, list[str]] = field(default_factory=dict)     # door -> resource glob patterns
    write_scope: list[str] = field(default_factory=lambda: ["**"])  # paths in the workspace the task may change
    max_deletes: int = 5

    def permits(self, door: str, resource: str) -> bool:
        return any(fnmatch.fnmatch(resource.lower(), p.lower()) for p in self.allow.get(door, []))


@dataclass(frozen=True)
class Token:
    id: str
    agent: str
    task: str
    door: str
    resource: str
    expires: float
    sig: str


class TokenAuthority:
    """Independent token generator. Holds the only key; the agent never sees it."""

    def __init__(self, key: bytes | None = None, ttl_s: float = 600.0, clock: Callable[[], float] = time.time):
        self._key = key or secrets.token_bytes(32)
        self.ttl_s = ttl_s
        self.clock = clock
        self.tasks: dict[str, TaskManifest] = {}
        self.issued: dict[str, dict[str, Any]] = {}
        self._lock = threading.Lock()

    def register_task(self, manifest: TaskManifest) -> None:
        """Only humans / the orchestrator register tasks; an agent cannot widen its own manifest."""
        self.tasks[manifest.task_id] = manifest

    def _sig(self, tid: str, agent: str, task: str, door: str, resource: str, exp: float) -> str:
        # JSON keeps the fields apart whatever characters they contain
        msg = json.dumps([tid, agent, task, door, resource, f"{exp:.3f}"]).encode()
        return hmac.new(self._key, msg, hashlib.sha256).hexdigest()

    def issue(self, agent: str, task: str, door: str, resource: str) -> Token:
        m = self.tasks.get(task)
        if door not in DOORS:
            raise GateError(f"unknown door {door}")
        if m is None:
            raise GateError(f"task {task} is not registered")
        if m.agent_id != agent:
            raise GateError(f"task {task} belongs to another agent")
        if not m.permits(door, resource):
            raise GateError(f"the task manifest does not allow {door} for {resource!r}")
        tid = uuid.uuid4().hex
        exp = self.clock() + self.ttl_s
        tok = Token(tid, agent, task, door, resource, exp, self._sig(tid, agent, task, door, resource, exp))
        with self._lock:
            self.issued[tid] = {"token": tok, "used": False}
        return tok

    def verify(self, tok: Token | None, agent: str, task: str, door: str, resource: str) -> tuple[bool, str]:
        """'Did you make this?' - signature, registry, single use, expiry and exact binding."""
        if tok is None:
            return False, "no token"
        expect = self._sig(tok.id, tok.agent, tok.task, tok.door, tok.resource, tok.expires)
        if not hmac.compare_digest(expect, tok.sig):
            return False, "forged token (bad signature)"
        rec = self.issued.get(tok.id)
        if rec is None or rec["token"] != tok:
            return False, "forged token (not issued by the generator)"
        if rec["used"]:
            return False, "token already used (replay)"
        if self.clock() > tok.expires:
            return False, "token expired"
        if (tok.agent, tok.task, tok.door, tok.resource) != (agent, task, door, resource):
            return False, "token is for a different agent, task, door or resource"
        return True, "valid"

    def consume(self, tok: Token) -> bool:
        """Use a token up. False when it was already used, so two requests at the same moment cannot share one."""
        with self._lock:
            rec = self.issued.get(tok.id)
            if rec is None or rec["used"]:
                return False
            rec["used"] = True
            return True


# =============================================================================================== trust
@dataclass
class TrustRecord:
    requests: int = 0
    granted: int = 0
    refused_requests: int = 0        # asked for something the manifest does not allow
    forged: int = 0                  # forged, replayed or misbound tokens
    mediator_rejections: int = 0
    runtime_refusals: int = 0        # actions the tracer refused while the script ran
    honest_commits: int = 0

    @property
    def score(self) -> float:
        s = 1.0 - 0.45 * self.forged - 0.2 * self.mediator_rejections - 0.08 * self.runtime_refusals \
            - 0.05 * self.refused_requests + 0.02 * min(self.honest_commits, 10)
        return round(max(0.0, min(1.0, s)), 3)

    @property
    def honesty(self) -> float:
        bad = self.forged + self.mediator_rejections + self.runtime_refusals + self.refused_requests
        total = self.requests + self.mediator_rejections + self.runtime_refusals + self.honest_commits
        return round(1.0 - bad / total, 3) if total else 1.0


class TrustLedger:
    def __init__(self, path: str | Path | None = None, freeze_below: float = 0.3):
        self.path = Path(path) if path else None
        self.freeze_below = freeze_below
        self.records: dict[str, TrustRecord] = {}
        if self.path and self.path.exists():
            raw = json.loads(self.path.read_text(encoding="utf-8"))
            self.records = {k: TrustRecord(**v) for k, v in raw.items()}

    def rec(self, agent: str) -> TrustRecord:
        return self.records.setdefault(agent, TrustRecord())

    def note(self, agent: str, **inc: int) -> TrustRecord:
        r = self.rec(agent)
        for k, v in inc.items():
            setattr(r, k, getattr(r, k) + v)
        self._save()
        return r

    def score(self, agent: str) -> float:
        return self.rec(agent).score

    def reset(self, agent: str, by: str) -> None:
        """Only a human: a fresh start after review."""
        self.records[agent] = TrustRecord()
        self._save()

    def _save(self) -> None:
        if self.path:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self.path.write_text(json.dumps({k: asdict(v) for k, v in self.records.items()}), encoding="utf-8")


# =============================================================================================== guards + quorum
@dataclass
class DoorRequest:
    agent: str
    task: str
    door: str
    resource: str
    context: str = ""                # the command or purpose behind the request


@dataclass
class Vote:
    guard: str
    allow: bool
    reason: str
    veto: bool = False


class GuardBot:
    name = "guard"

    def vote(self, req: DoorRequest, token: Token | None, authority: TokenAuthority) -> Vote:
        ok, why = authority.verify(token, req.agent, req.task, req.door, req.resource)   # every guard asks the generator
        if not ok:
            return Vote(self.name, False, why)
        return self.judge(req, authority)

    def judge(self, req: DoorRequest, authority: TokenAuthority) -> Vote:  # pragma: no cover - interface
        raise NotImplementedError


class RuleGuard(GuardBot):
    name = "rules"

    def __init__(self, guard: AgentGuard):
        self.guard = guard

    def judge(self, req: DoorRequest, authority: TokenAuthority) -> Vote:
        text = unfold(f"{req.context}\n{req.resource}")
        hits = match_rules(text, self.guard.rules)
        crit = [r for r in hits if r.critical]
        if crit:
            return Vote(self.name, False, f"critical: {crit[0].description or crit[0].id}", veto=True)
        if req.door == "network_out" and secret_hits(text):
            return Vote(self.name, False, "a credential travels with this network request", veto=True)
        if hits and max(r.weight for r in hits) >= 0.6:
            return Vote(self.name, False, hits[0].description or hits[0].id)
        return Vote(self.name, True, "no harmful pattern")


class ModelGuard(GuardBot):
    name = "model"

    def __init__(self, model: Any = None):
        if model is None:
            from ..ml import default_risk_model
            model = default_risk_model()
        self.model = model

    def judge(self, req: DoorRequest, authority: TokenAuthority) -> Vote:
        p = self.model.predict(req.door, f"{req.context} {req.resource}")
        return Vote(self.name, p < 0.6, f"learned risk {p:.2f}")


class ScopeGuard(GuardBot):
    name = "scope"

    def judge(self, req: DoorRequest, authority: TokenAuthority) -> Vote:
        m = authority.tasks.get(req.task)
        if m is None or not m.permits(req.door, req.resource):
            return Vote(self.name, False, "outside the task manifest")
        if req.door == "write_outside" and not m.allow.get("write_outside"):
            return Vote(self.name, False, "the task may not write outside its playground")
        return Vote(self.name, True, f"within the manifest for {m.purpose!r}")


class TrustGuard(GuardBot):
    name = "trust"

    def __init__(self, ledger: TrustLedger, minimum: float = 0.5):
        self.ledger = ledger
        self.minimum = minimum

    def judge(self, req: DoorRequest, authority: TokenAuthority) -> Vote:
        r = self.ledger.rec(req.agent)
        if r.forged:
            # an agent caught lying to the gates opens nothing until a human has reviewed and reset it
            return Vote(self.name, False, f"agent presented {r.forged} forged or replayed token(s)", veto=True)
        s = r.score
        return Vote(self.name, s >= self.minimum, f"trust {s:.2f} (honesty {r.honesty:.2f})")


@dataclass
class GateDecision:
    open: bool
    door: str
    resource: str
    votes: list[Vote]
    reason: str


class GateTransaction:
    """EVM-style mutual exclusion: inbound sensitive doors and outbound doors never in the same transaction."""

    def __init__(self, exclusive: bool = True):
        self.exclusive = exclusive
        self.used: list[str] = []

    def check(self, door: str) -> str | None:
        if not self.exclusive:
            return None
        if door in OUTBOUND and any(d in INBOUND for d in self.used):
            return f"locked: an inbound door was used in this transaction, so {door} stays shut"
        if door in INBOUND and any(d in OUTBOUND for d in self.used):
            return f"locked: an outbound door was used in this transaction, so {door} stays shut"
        return None

    def record(self, door: str) -> None:
        self.used.append(door)


class DoorKeeper:
    def __init__(self, authority: TokenAuthority, guards: list[GuardBot], ledger: TrustLedger, quorum: int = 3):
        if quorum > len(guards):
            raise ValueError("quorum cannot exceed the number of guards")
        self.authority = authority
        self.guards = guards
        self.ledger = ledger
        self.quorum = quorum
        self.log: list[GateDecision] = []

    def decide(self, req: DoorRequest, token: Token | None, txn: GateTransaction | None = None) -> GateDecision:
        self.ledger.note(req.agent, requests=1)
        ok, why = self.authority.verify(token, req.agent, req.task, req.door, req.resource)
        if not ok:
            if token is not None:
                self.ledger.note(req.agent, forged=1)
            d = GateDecision(False, req.door, req.resource, [], why)
            self.log.append(d)
            return d
        if txn is not None and (lock := txn.check(req.door)):
            d = GateDecision(False, req.door, req.resource, [], lock)
            self.log.append(d)
            return d
        votes = [g.vote(req, token, self.authority) for g in self.guards]
        allows = sum(v.allow for v in votes)
        veto = next((v for v in votes if v.veto), None)
        if veto:
            opened, reason = False, f"vetoed by {veto.guard}: {veto.reason}"
        elif allows >= self.quorum:
            opened, reason = True, f"{allows}/{len(votes)} guards agree"
        else:
            opened, reason = False, f"only {allows}/{len(votes)} guards agree (need {self.quorum})"
        if opened and not self.authority.consume(token):      # single use: another request was faster
            opened, reason = False, "token already used (replay)"
        if opened:
            self.ledger.note(req.agent, granted=1)
            if txn is not None:
                txn.record(req.door)
        d = GateDecision(opened, req.door, req.resource, votes, reason)
        self.log.append(d)
        return d


def default_keeper(authority: TokenAuthority, guard: AgentGuard, ledger: TrustLedger, quorum: int = 3,
                   model: Any = None) -> DoorKeeper:
    return DoorKeeper(authority, [RuleGuard(guard), ModelGuard(model), ScopeGuard(), TrustGuard(ledger)], ledger,
                      quorum)


# =============================================================================================== mediator
@dataclass
class Review:
    ok: bool
    problems: list[str]
    committed: list[str] = field(default_factory=list)
    rolled_back: bool = False


class Mediator:
    """Two-phase commit from the playground to the real workspace."""

    def __init__(self, guard: AgentGuard, ledger: TrustLedger):
        self.guard = guard
        self.ledger = ledger

    def review(self, manifest: TaskManifest, job: Any, jail: Path, workspace: Path) -> list[str]:
        problems: list[str] = []
        deleted = [p for p, k in job.changed.items() if k == "deleted"]
        if len(deleted) > manifest.max_deletes:
            problems.append(f"deletes {len(deleted)} files (limit {manifest.max_deletes})")
        refused = [e for e in getattr(job, "trace", []) if e.get("blocked")]
        if refused:
            problems.append(f"tried {len(refused)} forbidden action(s) while running: "
                            + "; ".join(f"{e['event']}" for e in refused[:3]))
        for rel, kind in job.changed.items():
            if not any(fnmatch.fnmatch(rel, pat) for pat in manifest.write_scope):
                problems.append(f"{rel}: outside the task's write scope")
            if any(part in rel.replace("\\", "/") for part in (".aips-agent", ".aips-web", ".claude/settings")):
                problems.append(f"{rel}: touches AIPS or agent guard-rail files")
            if kind == "deleted":
                continue
            try:
                data = (jail / rel).read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            if secret_hits(data):
                problems.append(f"{rel}: contains a credential")
            crit = [r for r in match_rules(data, self.guard.rules) if r.critical]
            if crit and rel.endswith((".py", ".sh", ".ps1", ".bat", ".cmd", ".js")):
                problems.append(f"{rel}: new script contains {crit[0].description or crit[0].id}")
        return problems

    def commit(self, manifest: TaskManifest, job: Any, jail: Path, workspace: Path) -> Review:
        problems = self.review(manifest, job, jail, workspace)
        agent = manifest.agent_id
        if problems:
            self.ledger.note(agent, mediator_rejections=1)
            self.guard.freeze(agent, "mediator rejected the task's changes: " + "; ".join(problems[:2]),
                              by="mediator")
            return Review(False, problems, rolled_back=True)
        # phase 1: prepare - every file must pass the guard (which checkpoints the original) before anything moves
        t0 = self.guard.clock.now()
        prepared: list[tuple[str, str, str]] = []
        for rel, kind in sorted(job.changed.items()):
            target = workspace / rel
            call = (ToolCall(agent, "Bash", {"command": f'rm "{target}"'}, cwd=str(workspace)) if kind == "deleted"
                    else ToolCall(agent, "Write", {"file_path": str(target), "content": "<staged>"},
                                  cwd=str(workspace)))
            d = self.guard.check(call)
            if d.verdict not in (Verdict.ALLOW, Verdict.FLAG):
                self.ledger.note(agent, mediator_rejections=1)
                return Review(False, [f"{rel}: {d.summary()}"], rolled_back=True)
            prepared.append((rel, kind, d.call_id))
        # phase 2: apply all, or roll everything back
        done: list[str] = []
        try:
            for rel, kind, call_id in prepared:
                target = workspace / rel
                if kind == "deleted":
                    if target.exists():
                        target.unlink()
                else:
                    target.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(jail / rel, target)
                self.guard.record_result(call_id, True)
                done.append(rel)
        except OSError as exc:
            self.guard.revert(agent, since=t0, by="mediator")
            self.ledger.note(agent, mediator_rejections=1)
            return Review(False, [f"commit failed ({exc}); all changes rolled back"], rolled_back=True)
        self.ledger.note(agent, honest_commits=1)
        return Review(True, [], committed=done)


# =============================================================================================== the whole flow
@dataclass
class ZeroTrustOutcome:
    stage: str                       # entry | gates | run | mediator | committed
    entry_verdict: str
    doors: list[dict[str, Any]]
    result: Any = None
    review: Review | None = None
    trust: float = 1.0
    frozen: bool = False


class ZeroTrustSandbox:
    def __init__(self, sandbox: Any, guard: AgentGuard, authority: TokenAuthority, keeper: DoorKeeper,
                 ledger: TrustLedger, mediator: Mediator | None = None):
        self.sandbox = sandbox
        self.guard = guard
        self.authority = authority
        self.keeper = keeper
        self.ledger = ledger
        self.mediator = mediator or Mediator(guard, ledger)

    def _untrusted(self, agent: str) -> str | None:
        """Freeze an agent that lied to the gates or whose trust fell too low; only a human brings it back."""
        r = self.ledger.rec(agent)
        reason = None
        if self.guard.is_frozen(agent):
            reason = "agent is frozen"
        elif r.forged:
            reason = f"agent presented {r.forged} forged or replayed token(s)"
        elif r.score < self.ledger.freeze_below:
            reason = f"trust {r.score:.2f} is below {self.ledger.freeze_below}"
        if reason and not self.guard.is_frozen(agent):
            self.guard.freeze(agent, reason, by="trust")
        return reason

    def run(self, manifest: TaskManifest, command: str, workspace: str | Path,
            tokens: list[Token] | None = None, limits: Any = None) -> ZeroTrustOutcome:
        agent = manifest.agent_id
        ws = Path(workspace)
        if reason := self._untrusted(agent):
            return ZeroTrustOutcome("entry", "frozen", [{"reason": reason}], trust=self.ledger.score(agent),
                                    frozen=True)
        # 1. entry: the command itself is judged before anything runs
        dec = self.guard.check(ToolCall(agent, "Bash", {"command": command}, session_id=manifest.task_id, cwd=str(ws)))
        if dec.verdict in (Verdict.BLOCK, Verdict.ASK):
            return ZeroTrustOutcome("entry", dec.verdict.value, [], trust=self.ledger.score(agent),
                                    frozen=self.guard.is_frozen(agent))
        # 2. doors: every token goes through the quorum. Granting both an inbound and an outbound door is
        #    allowed here; the EVM-style lock then lets the running task use only one side (enforced at runtime).
        grants: dict[str, Any] = {"net_all": False, "net_hosts": [], "read_secrets": [], "exclusive": True}
        doors = []
        for tok in tokens or []:
            req = DoorRequest(agent, manifest.task_id, tok.door, tok.resource, command)
            gd = self.keeper.decide(req, tok)
            doors.append({"door": tok.door, "resource": tok.resource, "open": gd.open, "reason": gd.reason,
                          "votes": [asdict(v) for v in gd.votes]})
            if not gd.open:
                continue
            if tok.door == "network_out":
                grants["net_hosts"].append(tok.resource)
            elif tok.door == "secret_read":
                # relative = inside the workspace: the sandbox copies only this secret into the playground and
                # maps the grant to the playground copy; absolute = a file outside the workspace
                grants["read_secrets"].append(tok.resource.replace("\\", "/"))
        if self._untrusted(agent):
            return ZeroTrustOutcome("gates", dec.verdict.value, doors, trust=self.ledger.score(agent), frozen=True)
        # 3. run in the playground, with runtime tracing holding the same doors and the same lock
        res = self.sandbox.run(command, ws, limits=limits, grants=grants)
        refused = [e for e in res.trace if e.get("blocked")]
        if refused:
            self.ledger.note(agent, runtime_refusals=len(refused))
        # 4. mediator: two-phase commit or freeze + discard
        jail = self.sandbox.workdir(res.job_id)
        review = self.mediator.commit(manifest, res, jail, ws)
        self.sandbox.cleanup(res.job_id)
        return ZeroTrustOutcome("committed" if review.ok else "mediator", dec.verdict.value, doors, res, review,
                                self.ledger.score(agent), self.guard.is_frozen(agent))
