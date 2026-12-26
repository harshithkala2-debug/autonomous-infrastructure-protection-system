"""The AIPS web hub: the orchestrator every protected machine connects to.

Topology is a star inside one closed trust domain. Nodes connect *out* to the hub (so a node behind NAT or in a
cloud VPC needs no open ports) and pull work. The hub:

* authenticates every request with the trust domain and signs every response;
* keeps a registry of nodes (roles, last heartbeat, telemetry) and scores telemetry with an Isolation Forest;
* routes sandbox jobs to the least-loaded sandbox node, with leases: a job whose node goes silent is moved to
  another node, and a node that answers for a job it does not hold is quarantined;
* keeps protected storage, replicates every object to ``replication`` storage nodes and repairs a corrupted
  local copy from a replica (a replica that returns wrong data is quarantined);
* turns intrusions (forged / replayed / revoked requests), quarantines and anomalies into AIPS findings;
* accepts human approvals only with a token made from the human's passphrase (see :mod:`aips.web.human`).

Everything the hub accepts, rejects or decides is written to a tamper-evident audit ledger.
"""

from __future__ import annotations

import base64
import json
import logging
import math
import ssl
import threading
import time
import uuid
from collections import defaultdict, deque
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable

from ..agents.sandbox import SandboxResult
from ..backup.store import IntegrityError, atomic_write
from ..core.audit import AuditLedger
from ..core.models import Category, Evidence, Finding, Severity
from ..ml.isolation import IsolationForest
from .human import ApprovalError, HumanLock
from .storage import ProtectedStore, RetentionLocked
from .trust import TrustDomain, TrustError

log = logging.getLogger("aips.web")
METRICS = ("cpu", "memory", "processes", "jobs_running", "errors", "net_kbps")
MAX_BODY = 64 * 1024 * 1024
MAX_FINDINGS = 5000
MAX_PENDING_APPROVALS = 200
KEEP_DONE_S = 3600.0               # finished jobs stay visible this long
QUEUED_MAX_S = 86400.0             # a job nobody could take in a day has failed
PROXY_HEADERS = {"x-forwarded-for", "x-forwarded-host", "forwarded", "via", "x-real-ip"}


@dataclass
class NodeInfo:
    node: str
    roles: list[str]
    last_seen: float = 0.0
    addr: str = ""
    metrics: dict[str, float] = field(default_factory=dict)
    history: deque = field(default_factory=lambda: deque(maxlen=500))
    running: int = 0
    anomaly: float = 0.0
    quarantined: str = ""
    reported: set[str] | None = None         # out-of-range metrics already reported in this anomaly episode


@dataclass
class Job:
    id: str
    type: str                      # sandbox | replicate | fetch
    role: str
    payload: dict[str, Any]
    created: float
    status: str = "queued"         # queued | leased | done | failed
    node: str = ""
    lease_until: float = 0.0
    attempts: int = 0
    result: Any = None
    target: str = ""               # a specific node (replicate / fetch), or "" for any
    exclude: set[str] = field(default_factory=set)
    holders: set[str] = field(default_factory=set)      # every node that was ever given this job
    leased_at: float = 0.0
    finished: float = 0.0
    done: threading.Event = field(default_factory=threading.Event)


class WebHub:
    def __init__(self, domain: TrustDomain, state_dir: str | Path, human: HumanLock | None = None,
                 replication: int = 2, lease_s: float = 60.0, offline_s: float = 30.0,
                 on_finding: Callable[[Finding], None] | None = None, clock: Callable[[], float] = time.time,
                 retention_s: float = 7 * 86400, anomaly_threshold: float = 0.68):
        self.domain = domain
        self.state = Path(state_dir)
        self.state.mkdir(parents=True, exist_ok=True)
        self.human = human or HumanLock(self.state / "human.json")
        self.audit = AuditLedger(self.state / "web-audit.jsonl", key=domain.subkey("audit"))
        self.store = ProtectedStore(self.state / "storage", domain.subkey("storage-index"), retention_s=retention_s)
        self.replication = replication
        self.lease_s = lease_s
        self.offline_s = offline_s
        self.on_finding = on_finding
        self.clock = clock
        self.anomaly_threshold = anomaly_threshold
        self.nodes: dict[str, NodeInfo] = {}
        self.jobs: dict[str, Job] = {}
        self._replica_path = self.state / "replicas.json"
        self.replicas: dict[str, set[str]] = self._load_replicas()   # digest -> nodes that confirmed a copy
        self.approvals: dict[str, dict[str, Any]] = {}
        self.findings: list[Finding] = []
        self.rejections: dict[str, deque] = defaultdict(lambda: deque(maxlen=100))
        self.counters: dict[str, int] = defaultdict(int)
        self._lock = threading.RLock()
        self._forest: IsolationForest | None = None
        self._forest_n = 0
        self._ranges: list[tuple[float, float]] = []
        self._storage_check: tuple[float, dict[str, Any]] | None = None

    def _load_replicas(self) -> dict[str, set[str]]:
        """Who holds which copy must survive a restart, or nothing could be repaired afterwards. The file needs no
        protection of its own: whatever a node returns is checked against the content hash."""
        out: dict[str, set[str]] = defaultdict(set)
        try:
            for digest, nodes in json.loads(self._replica_path.read_text(encoding="utf-8")).items():
                out[str(digest)] = {str(n) for n in nodes}
        except FileNotFoundError:
            pass
        except (OSError, ValueError, TypeError, AttributeError) as exc:
            log.warning("replica list is unreadable (%s); starting with an empty one", exc)
        return out

    def _save_replicas(self) -> None:
        try:
            atomic_write(self._replica_path, json.dumps({k: sorted(v) for k, v in self.replicas.items() if v}).encode())
        except OSError as exc:
            log.error("replica list could not be saved: %s", exc)

    # ===================================================================================== findings
    def _finding(self, signal: str, severity: Severity, title: str, asset: str, detail: dict[str, Any],
                 category: Category = Category.SECURITY, confidence: float = 0.9) -> Finding:
        now = self.clock()
        f = Finding(detector="web.hub", category=category, severity=severity, confidence=confidence, asset_id=asset,
                    title=title, description=json.dumps(detail, default=str)[:1500], created_at=now, signal=signal,
                    tags={"key": asset}, evidence=[Evidence("web", "web.hub", detail, now)])
        self.findings.append(f)
        del self.findings[:-MAX_FINDINGS]
        self.audit.append("web.hub", f"finding.{signal}", {"asset": asset, "title": title, **detail})
        if self.on_finding:
            self.on_finding(f)
        return f

    def _reject(self, ip: str, code: str, path: str, node: str | None) -> None:
        now = self.clock()
        if len(self.rejections) > 10_000 and ip not in self.rejections:
            self.rejections.pop(next(iter(self.rejections)))
        q = self.rejections[ip]
        q.append(now)
        self.counters[f"rejected_{code}"] += 1
        self.audit.append("web.hub", "request.rejected", {"code": code, "path": path, "claimed_node": node or "",
                                                          "source": ip})
        recent = [t for t in q if t > now - 60]
        if code in ("bad_signature", "replay", "revoked", "stale_credential", "unknown_domain") or len(recent) == 5:
            sev = Severity.HIGH if code in ("replay", "revoked", "bad_signature") else Severity.MEDIUM
            self._finding("web_intrusion", sev, f"rejected {code} request to the AIPS web from {ip}",
                          f"web:{node or ip}", {"code": code, "path": path, "source": ip, "claimed_node": node or "",
                                                "recent_rejections": len(recent)})

    def quarantine(self, node: str, reason: str) -> None:
        with self._lock:
            info = self.nodes.get(node)
            if info and info.quarantined:
                return
            self.domain.revoke(node)
            if info:
                info.quarantined = reason
            for job in self.jobs.values():
                if job.node == node and job.status == "leased":
                    self._requeue(job, f"node {node} quarantined")
            for holders in self.replicas.values():
                holders.discard(node)
            self._save_replicas()
        self._finding("web_node_quarantined", Severity.HIGH, f"node {node} quarantined: {reason}", f"web:{node}",
                      {"node": node, "reason": reason})

    # ===================================================================================== registry / telemetry
    def heartbeat(self, node: str, roles: list[str], metrics: dict[str, Any], addr: str) -> dict[str, Any]:
        now = self.clock()
        with self._lock:
            info = self.nodes.get(node) or NodeInfo(node, roles)
            info.roles, info.last_seen, info.addr = roles, now, addr
            values = {k: float(metrics.get(k, 0.0)) for k in METRICS}
            if not all(math.isfinite(v) for v in values.values()):
                raise ValueError("metrics must be finite numbers")
            info.metrics = values
            vec = [info.metrics[k] for k in METRICS]
            info.history.append(vec)
            self.nodes[node] = info
            self._score(info, vec)
            for job in self.jobs.values():           # alive and still working: it keeps the job, up to the job's limit
                if job.status == "leased" and job.node == node and now - job.leased_at < self._run_limit(job):
                    job.lease_until = max(job.lease_until, now + self.lease_s)
        return {"ok": True, "time": now}

    def _run_limit(self, job: Job) -> float:
        limits = job.payload.get("limits")
        try:
            t = float((limits or {}).get("timeout_s", 60.0)) if job.type == "sandbox" else 0.0
        except (TypeError, ValueError, AttributeError):
            t = 60.0
        return self.lease_s + (min(t, 3600.0) if t > 0 else 0.0)

    def _score(self, info: NodeInfo, vec: list[float]) -> None:
        pool = [v for n in self.nodes.values() for v in list(n.history)[:-1]] if len(info.history) > 1 else []
        if len(pool) < 40:
            return
        if self._forest is None or len(pool) - self._forest_n >= 100:
            self._forest = IsolationForest(n_trees=60, sample_size=128).fit(pool[-1500:])
            self._forest_n = len(pool)
            cols = list(zip(*pool[-1500:]))
            self._ranges = [(min(c), max(c)) for c in cols]
        score = self._forest.score(vec)
        # Isolation Forest cannot split a feature that never varied in training (e.g. errors always 0);
        # a value far outside every value ever seen is then reported directly.
        far = [METRICS[i] for i, (x, (lo, hi)) in enumerate(zip(vec, self._ranges))
               if x > hi + max(5.0, (hi - lo)) * 2 or x < lo - max(5.0, (hi - lo)) * 2]
        if len(far) >= 2:
            score = max(score, 0.8)
        info.anomaly = score
        if score < self.anomaly_threshold:
            info.reported = None
        elif info.reported is None or set(far) - info.reported:
            # once per episode and again when it gets worse, not on every heartbeat
            info.reported = set(far) | (info.reported or set())
            self._finding("web_node_anomaly", Severity.MEDIUM,
                          f"node {info.node} telemetry is unusual (score {info.anomaly:.2f})",
                          f"web:{info.node}", {"node": info.node, "score": info.anomaly, "metrics": info.metrics,
                                               "far_outside_history": far},
                          category=Category.SECURITY, confidence=min(0.9, info.anomaly))

    def tick(self) -> dict[str, Any]:
        """Expire leases and mark silent nodes. Call every few seconds."""
        now = self.clock()
        moved = 0
        with self._lock:
            for job in self.jobs.values():
                if job.status == "leased" and now > job.lease_until:
                    self._requeue(job, f"lease expired on {job.node}")
                    moved += 1
                elif job.status == "queued" and now - job.created > QUEUED_MAX_S:
                    self._finish(job, "failed", {"error": "no node took this job"})
            for jid in [j.id for j in self.jobs.values() if j.finished and now - j.finished > KEEP_DONE_S]:
                del self.jobs[jid]
            offline = [n.node for n in self.nodes.values() if now - n.last_seen > self.offline_s]
        return {"requeued": moved, "offline": offline}

    def _requeue(self, job: Job, why: str) -> None:
        self.audit.append("web.hub", "job.requeued", {"job": job.id, "from": job.node, "why": why})
        self._release(job)
        job.exclude.add(job.node)
        job.status, job.node, job.lease_until = "queued", "", 0.0
        if job.attempts >= 3:
            self._finish(job, "failed", {"error": f"gave up after {job.attempts} attempts ({why})"})

    def _release(self, job: Job) -> None:
        info = self.nodes.get(job.node)
        if info is not None and job.status == "leased":
            info.running = max(0, info.running - 1)

    def _finish(self, job: Job, status: str, result: Any) -> None:
        job.status, job.result, job.finished = status, result, self.clock()
        job.payload = {k: v for k, v in job.payload.items() if k not in ("files", "data")}     # can be megabytes
        job.done.set()

    def online(self, role: str) -> list[NodeInfo]:
        now = self.clock()
        return [n for n in self.nodes.values() if role in n.roles and not n.quarantined
                and now - n.last_seen <= self.offline_s and self.domain.roles(n.node)]

    # ===================================================================================== jobs
    def submit(self, type_: str, role: str, payload: dict[str, Any], target: str = "") -> Job:
        job = Job(uuid.uuid4().hex[:16], type_, role, payload, self.clock(), target=target)
        with self._lock:
            self.jobs[job.id] = job
        self.audit.append("web.hub", "job.submitted", {"job": job.id, "type": type_, "target": target})
        return job

    def poll(self, node: str) -> dict[str, Any] | None:
        now = self.clock()
        with self._lock:
            info = self.nodes.get(node)
            roles = set(self.domain.roles(node))
            for job in sorted(self.jobs.values(), key=lambda j: j.created):
                if job.status != "queued" or job.role not in roles:
                    continue
                if job.target and job.target != node:
                    continue
                if node in job.exclude and not job.target and any(n.node not in job.exclude
                                                                  for n in self.online(job.role)):
                    continue                         # it lost this job before; others can take it
                if job.type == "sandbox" and info is not None:
                    # least-loaded routing: leave the job for an idler sandbox node if there is one
                    idler = [n for n in self.online("sandbox") if n.running < info.running and n.node not in job.exclude]
                    if idler:
                        continue
                job.status, job.node, job.lease_until = "leased", node, now + self.lease_s
                job.leased_at = now
                job.holders.add(node)
                job.attempts += 1
                if info is not None:
                    info.running += 1
                return {"id": job.id, "type": job.type, "payload": job.payload}
        return None

    def complete(self, node: str, job_id: str, result: Any) -> dict[str, Any]:
        with self._lock:
            job = self.jobs.get(job_id)
            if job is None or node in job.holders and (job.status != "leased" or job.node != node):
                # finished too late, or for a job from before a hub restart: not used, but no reason for suspicion
                self.audit.append("web.hub", "job.late_result", {"job": job_id[:64], "node": node})
                return {"ok": False, "ignored": True}
            if job.node != node:
                held_by = job.node
                self.audit.append("web.hub", "job.forged_result", {"job": job_id, "node": node, "held_by": held_by})
                bad = True
            else:
                bad = False
                self._release(job)
                if job.type == "replicate" and isinstance(result, dict) and result.get("stored") \
                        and result.get("digest") == job.payload["digest"]:
                    self.replicas[job.payload["digest"]].add(node)
                    self._save_replicas()
                self.audit.append("web.hub", "job.done", {"job": job.id, "type": job.type, "node": node})
                self._finish(job, "done", result)
        if bad:
            self.quarantine(node, f"sent a result for job {job_id} it was not assigned (forged result)")
            return {"ok": False}
        return {"ok": True}

    def wait(self, job: Job, timeout: float) -> Any:
        if not job.done.wait(timeout):
            with self._lock:
                if not job.done.is_set():            # nobody is waiting any more: do not run it later
                    self._release(job)
                    self._finish(job, "failed", {"error": "the caller stopped waiting"})
                    raise TimeoutError(f"job {job.id} did not finish in {timeout:.0f}s")
        if job.status == "failed":
            raise RuntimeError(job.result.get("error", "job failed"))
        return job.result

    def remote_sandbox(self, request: dict[str, Any], timeout: float = 300.0) -> SandboxResult:
        """Run a command on a sandbox node (the ``remote`` callable of :class:`HybridSandbox`)."""
        if not self.online("sandbox"):
            raise RuntimeError("no sandbox node is online")
        payload = {"command": request["command"], "limits": request.get("limits", {}), "agent": request.get("agent"),
                   "files": {k: base64.b64encode(v).decode() for k, v in request.get("files", {}).items()}}
        job = self.submit("sandbox", "sandbox", payload)
        res = SandboxResult.from_dict(self.wait(job, timeout))
        res.node = job.node
        return res

    # ===================================================================================== storage
    def storage_put(self, name: str, data: bytes, by: str) -> dict[str, Any]:
        v = self.store.put(name, data, by, self.clock())
        targets = [n.node for n in self.online("storage")][: self.replication]
        for t in targets:
            self.submit("replicate", "storage", {"digest": v.digest, "data": base64.b64encode(data).decode()},
                        target=t)
        return {"name": name, "version": v.version, "digest": v.digest, "size": v.size, "replicating_to": targets}

    def storage_get(self, name: str, version: int | None = None, timeout: float = 10.0) -> tuple[dict[str, Any], bytes]:
        try:
            v, data = self.store.get(name, version)
            return {"name": name, "version": v.version, "digest": v.digest, "repaired": False}, data
        except IntegrityError as exc:
            vs = self.store.versions(name)
            if not vs or "index" in str(exc):
                raise
            v = vs[-1] if version is None else next(x for x in vs if x.version == version)
        data = self._repair(v.digest, timeout)
        return {"name": name, "version": v.version, "digest": v.digest, "repaired": True}, data

    def _repair(self, digest: str, timeout: float) -> bytes:
        self._finding("storage_corruption", Severity.HIGH, f"stored object {digest[:12]} failed its integrity check",
                      "web:storage", {"digest": digest}, category=Category.DATA_INTEGRITY)
        holders = [n for n in self.replicas.get(digest, set()) if n in {x.node for x in self.online("storage")}]
        for node in holders:
            job = self.submit("fetch", "storage", {"digest": digest}, target=node)
            try:
                res = self.wait(job, timeout)
            except (TimeoutError, RuntimeError):
                continue
            if not isinstance(res, dict) or "data" not in res:
                # an honest "my copy is bad too" is not a lie: try the next replica
                self.audit.append("web.hub", "storage.replica_unavailable", {"digest": digest, "node": node,
                                                                             "detail": str(res)[:200]})
                continue
            data = base64.b64decode(res["data"])
            try:
                self.store.repair(digest, data)
            except IntegrityError:
                self.quarantine(node, f"returned a replica of {digest[:12]} with the wrong content")
                continue
            self.audit.append("web.hub", "storage.repaired", {"digest": digest, "from": node})
            return data
        raise IntegrityError(f"object {digest[:12]} is corrupted and no healthy replica answered")

    # ===================================================================================== human approvals
    def request_approval(self, kind: str, action: str, payload: dict[str, Any] | None = None) -> str:
        rid = uuid.uuid4().hex[:12]
        with self._lock:
            if sum(1 for a in self.approvals.values() if a["status"] == "pending") >= MAX_PENDING_APPROVALS:
                raise RuntimeError("too many approval requests are waiting")
            decided = [k for k, a in self.approvals.items() if a["status"] != "pending"]
            for k in decided[:-MAX_PENDING_APPROVALS]:
                del self.approvals[k]
            self.approvals[rid] = {"id": rid, "kind": kind, "action": action, "payload": payload or {},
                                   "created": self.clock(), "status": "pending"}
        self.audit.append("web.hub", "approval.requested", {"id": rid, "kind": kind, "action": action})
        return rid

    def approve(self, request_id: str, token: str) -> dict[str, Any]:
        req = self.approvals.get(request_id)
        if req is None or req["status"] != "pending":
            raise ApprovalError("no such pending request")
        try:
            self.human.verify(token, request_id, req["action"], self.clock())
        except ApprovalError as exc:
            self.audit.append("web.hub", "approval.refused", {"id": request_id, "why": str(exc)})
            self._finding("web_fake_approval", Severity.HIGH, f"invalid approval for {req['kind']} was refused",
                          "web:approvals", {"id": request_id, "kind": req["kind"], "why": str(exc)})
            raise
        with self._lock:
            if req["status"] != "pending":           # two approvals at the same moment: the action runs once
                raise ApprovalError("no such pending request")
            req["status"] = "approved"
        out = self._execute(req)
        self.audit.append("human", "approval.granted", {"id": request_id, "kind": req["kind"], "result": out})
        return out

    def _execute(self, req: dict[str, Any]) -> dict[str, Any]:
        kind, p = req["kind"], req["payload"]
        if kind == "storage.delete":
            try:
                self.store.delete(p["name"], "human", self.clock())
                return {"deleted": p["name"]}
            except RetentionLocked as exc:
                return {"error": str(exc)}
        if kind == "node.readmit":
            with self._lock:
                info = self.nodes.get(p["node"])
                if info:
                    info.quarantined = ""
            return {"readmitted": p["node"], "note": "issue a fresh credential with: aips web issue"}
        if kind == "custom":
            return {"approved": req["action"]}
        return {"error": f"unknown approval kind {kind}"}

    # ===================================================================================== status
    def status(self, cached: bool = False) -> dict[str, Any]:
        """``cached`` (used for requests from nodes) re-checks the storage and the audit log once a minute at most:
        a full check reads every stored object."""
        now = self.clock()
        with self._lock:
            nodes = [{"node": n.node, "roles": n.roles, "online": now - n.last_seen <= self.offline_s,
                      "last_seen_s": round(now - n.last_seen, 1), "running": n.running, "anomaly": n.anomaly,
                      "quarantined": n.quarantined, "metrics": n.metrics} for n in self.nodes.values()]
            jobs: dict[str, int] = defaultdict(int)
            for j in self.jobs.values():
                jobs[j.status] += 1
        ok, _, why = self.audit.verify_cached() if cached else self.audit.verify()
        if not cached or self._storage_check is None or time.monotonic() - self._storage_check[0] > 60:
            self._storage_check = (time.monotonic(), self.store.verify())
        return {"domain": self.domain.domain, "nodes": nodes, "jobs": dict(jobs), "storage": self._storage_check[1],
                "human_unlocked": self.human.unlocked, "audit": why if ok else f"BROKEN: {why}",
                "findings": len(self.findings), "counters": dict(self.counters),
                "pending_approvals": [a for a in self.approvals.values() if a["status"] == "pending"]}

    # ===================================================================================== HTTP
    def handle(self, method: str, path: str, body: bytes, headers: dict[str, str], ip: str) -> tuple[int, Any, str]:
        """Return (status, payload, node). ``node`` is "" for unauthenticated (human) routes."""
        if path in ("/web/approve", "/web/approvals"):
            # behind a proxy on this machine every request would look local
            if ip not in ("127.0.0.1", "::1") or PROXY_HEADERS & {k.lower() for k in headers}:
                return 403, {"error": "approvals are accepted on the hub machine only"}, ""
            if path == "/web/approvals":
                return 200, [a for a in self.approvals.values() if a["status"] == "pending"], ""
            try:
                b = _json_object(body)
            except ValueError as exc:
                return 400, {"error": str(exc)}, ""
            try:
                return 200, self.approve(str(b.get("request_id")), str(b.get("token"))), ""
            except ApprovalError as exc:
                return 403, {"error": str(exc)}, ""
        try:
            m = self.domain.verify(method, path, body, headers, self.clock())
        except TrustError as exc:
            claimed = next((v for k, v in headers.items() if k.lower() == "x-aips-node"), None)
            self._reject(ip, exc.code, path, claimed)
            return 401, {"error": exc.code}, ""
        node = m.node
        try:
            b = _json_object(body)
        except ValueError as exc:
            return 400, {"error": str(exc)}, node
        roles = set(m.roles)

        def need(role: str) -> None:
            if role not in roles:
                raise PermissionError(f"node {node} lacks role {role}")

        try:
            if path == "/web/heartbeat":
                return 200, self.heartbeat(node, sorted(roles), b.get("metrics", {}), ip), node
            if path == "/web/poll":
                return 200, {"job": self.poll(node)}, node
            if path == "/web/result":
                return 200, self.complete(node, str(b.get("job_id")), b.get("result")), node
            if path == "/web/status":
                return 200, self.status(cached=True), node
            if path == "/web/storage/put":
                need("client")
                return 200, self.storage_put(str(b["name"]), base64.b64decode(b["data"]), node), node
            if path == "/web/storage/get":
                need("client")
                meta, data = self.storage_get(str(b["name"]), b.get("version"))
                return 200, {**meta, "data": base64.b64encode(data).decode()}, node
            if path == "/web/sandbox/run":
                need("client")
                files = {k: base64.b64decode(v) for k, v in b.get("files", {}).items()}
                timeout, limits = float(b.get("timeout", 300)), b.get("limits") or {}
                if not isinstance(b["command"], str) or not isinstance(limits, dict) or not 0 < timeout <= 86400:
                    raise ValueError("bad command, limits or timeout")
                res = self.remote_sandbox({"command": b["command"], "files": files, "limits": limits,
                                           "agent": node}, timeout=min(timeout, 3600.0))
                return 200, res.to_dict(), node
            if path == "/web/approval/request":
                need("client")
                return 200, {"request_id": self.request_approval(str(b["kind"]), str(b["action"]),
                                                                 b.get("payload"))}, node
            return 404, {"error": "unknown route"}, node
        except PermissionError as exc:
            self.audit.append("web.hub", "request.forbidden", {"node": node, "path": path, "why": str(exc)})
            return 403, {"error": str(exc)}, node
        except (KeyError, ValueError, TypeError, AttributeError, IntegrityError, TimeoutError, RuntimeError) as exc:
            return 400, {"error": f"{type(exc).__name__}: {exc}"}, node
        except Exception:  # noqa: BLE001 - e.g. a full disk: answer the node, keep the details in the log
            log.exception("request %s from %s failed", path, node)
            return 500, {"error": "internal error"}, node


def _json_object(body: bytes) -> dict[str, Any]:
    try:
        b = json.loads(body or b"{}")
    except (ValueError, RecursionError) as exc:
        raise ValueError("body must be a JSON object") from exc
    if not isinstance(b, dict):
        raise ValueError("body must be a JSON object")
    return b


def make_server(hub: WebHub, host: str = "127.0.0.1", port: int = 8443, certfile: str | None = None,
                keyfile: str | None = None) -> ThreadingHTTPServer:
    class Handler(BaseHTTPRequestHandler):
        server_version = "AIPS-web"
        sys_version = ""
        timeout = 60                                 # seconds of silence before a connection is dropped

        def log_message(self, fmt: str, *args: Any) -> None:
            log.debug("%s " + fmt, self.client_address[0], *args)

        def _do(self, method: str) -> None:
            length = self.headers.get("Content-Length") or "0"
            if not (length.isascii() and length.isdigit()):
                self.send_error(400)
                return
            n = int(length[:20])
            if n > MAX_BODY:
                self.send_error(413)
                return
            body = self.rfile.read(n) if n else b""
            path = self.path.split("?", 1)[0]
            status, payload, node = hub.handle(method, path, body, dict(self.headers.items()), self.client_address[0])
            data = json.dumps(payload, default=str).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            if node and hub.domain.roles(node) is not None and node in hub.domain.members:
                nonce = self.headers.get("X-AIPS-Nonce", "")
                for k, v in hub.domain.sign_response(node, nonce, status, data).items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self) -> None:  # noqa: N802
            self._do("GET")

        def do_POST(self) -> None:  # noqa: N802
            self._do("POST")

    srv = ThreadingHTTPServer((host, port), Handler)
    if certfile:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(certfile, keyfile)
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True,
                                     do_handshake_on_connect=False)   # one silent client must not block the rest
    return srv


def serve_background(hub: WebHub, host: str = "127.0.0.1", port: int = 0, **tls: Any) -> tuple[ThreadingHTTPServer, str]:
    srv = make_server(hub, host, port, **tls)
    threading.Thread(target=srv.serve_forever, daemon=True, name="aips-web-hub").start()
    scheme = "https" if tls.get("certfile") else "http"
    return srv, f"{scheme}://{host}:{srv.server_address[1]}"
