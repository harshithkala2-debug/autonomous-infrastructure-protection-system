"""Control-plane HTTP API (standard library only).

Authentication: ``Authorization: Bearer <token>`` (constant-time compare).
``GET /health`` is unauthenticated for load-balancer probes; everything else
requires a token.

There are two kinds of token. The *shared* token is for programs: it reads,
reports events and findings, asks about agent calls and can engage the kill
switch. A *personal* token (``[api.people]``) belongs to one human: decisions
made with it are recorded under that person's name, whatever the body says.
Once people are configured, decisions need a personal token. Without them the
shared token may decide too, but it counts as one person: it can't give both
approvals of the two-person rule.

Endpoints::

    GET  /health                          liveness
    GET  /status                          system overview
    GET  /metrics                         Prometheus text format
    GET  /incidents[?status=open]         incidents
    GET  /incidents/{id}                  one incident with full timeline
    POST /incidents/{id}/close            {"by", "resolution", "false_positive"}
    GET  /approvals                       pending approvals
    POST /approvals/{id}/approve          {"approver", "note"}
    POST /approvals/{id}/reject           {"approver", "note"}
    GET  /valves                          valve positions
    POST /killswitch                      {"engaged": true, "by", "reason"}
    POST /access-events                   {"identity_id","action","resource","source_ip","success","session_id"}
    POST /findings                        external finding injection (same schema as ExternalAlertDetector)
    POST /appeals                         {"identity_id", "submitted_by", "reason"}
    POST /appeals/{id}/review             {"reviewer","grant","note","allow_action","allow_resource"}
    POST /baselines/{asset}               {"approved_by"} - capture current config as known-good
    GET  /mesh                            layer capabilities, call statistics, recent inter-layer calls
    POST /mesh/call                       {"target","capability","payload"} - read-only capabilities only
    GET  /experience[?signal=&asset=]     history summary, per-strategy track record, similar episodes
    POST /agents/check                    {"agent","tool","args","session","cwd"} - judge an AI agent's tool call
    POST /agents/result                   {"call_id","success","output"} - report what the call returned
    GET  /agents[?agent=]                 agent guard status and recent tool calls
    POST /agents/{agent}/release          {"by","reason"} - a human unfreezes an agent (URL-encode the id)
    GET  /audit?limit=100                 recent audit records
    GET  /audit/verify                    verify the hash chain
"""

from __future__ import annotations

import hmac
import json
import logging
import math
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable
from urllib.parse import parse_qs, unquote, urlparse

from ..agents.guard import ToolCall
from ..core.policy import person
from ..core.models import Category, Evidence, Finding, IncidentStatus, Severity, to_jsonable
from ..identity.guard import AccessEvent
from ..orchestrator import AIPS

log = logging.getLogger("aips.api")
MAX_BODY = 1 << 20


class ApiError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


TEXT_FIELDS = {"by", "resolution", "approver", "note", "reason", "identity_id", "action", "resource", "source_ip",
               "session_id", "asset", "title", "description", "signal", "source", "category", "submitted_by", "reviewer",
               "allow_action", "allow_resource", "approved_by", "target", "capability", "agent", "tool", "session",
               "cwd", "call_id"}
NAME_FIELDS = {"by", "approver", "reviewer", "approved_by", "submitted_by"}
BOOL_FIELDS = {"engaged", "false_positive", "grant", "success"}


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out = dict(pairs)
    if len(out) != len(pairs):                           # two readers could disagree on which value counts
        raise ValueError("the same key appears twice in the body")
    return out


def _check_types(body: dict[str, Any]) -> None:
    for k, v in body.items():
        if k in TEXT_FIELDS and v is not None and not isinstance(v, str):
            raise ValueError(f"'{k}' must be text")
        if k in BOOL_FIELDS and not isinstance(v, bool):
            raise ValueError(f"'{k}' must be true or false")      # "false" as a string must not be guessed at


def _encode(payload: Any) -> bytes:
    return json.dumps(to_jsonable(payload), default=str).encode()


def check_people(token: str, people: dict[str, str]) -> dict[str, str]:
    """Personal tokens by normalised name. ValueError if two people could be one, or one could be two."""
    out: dict[str, str] = {}
    for name, own in people.items():
        who = person(name)
        if who in out:
            raise ValueError(f"'{name}' is listed twice in [api.people]")
        if not own or len(own) < 16:
            raise ValueError(f"the personal token of {who} must be at least 16 characters")
        if own == token or own in out.values():
            raise ValueError(f"the token of {who} is also used by someone else; everyone needs their own")
        out[who] = own
    return out


def make_handler(aips: AIPS, token: str, lock: threading.RLock,
                 people: dict[str, str] | None = None) -> type[BaseHTTPRequestHandler]:
    people = check_people(token, people or {})
    human_only: set[Callable[..., Any]] = set()
    routes: list[tuple[str, str, Callable[..., Any]]] = []

    def human(fn):
        """A decision only a person may make."""
        human_only.add(fn)
        return fn

    def route(method: str, pattern: str):
        def deco(fn):
            routes.append((method, pattern, fn))
            return fn
        return deco

    def match(pattern: str, path: str) -> dict[str, str] | None:
        pp, sp = pattern.strip("/").split("/"), path.strip("/").split("/")
        if len(pp) != len(sp):
            return None
        out = {}
        for a, b in zip(pp, sp):
            if a.startswith("{"):
                out[a[1:-1]] = unquote(b)
            elif a != b:
                return None
        return out

    def need(body: dict, *keys: str) -> None:
        missing = [k for k in keys if not body.get(k)]
        if missing:
            raise ApiError(400, f"missing field(s): {', '.join(missing)}")

    def finite(value: Any, name: str, lo: float = float("-inf"), hi: float = float("inf")) -> float:
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) \
                or not lo <= value <= hi:
            raise ApiError(400, f"'{name}' is not a valid number")
        return float(value)

    def limit(q: dict, default: int, most: int) -> int:
        raw = q.get("limit", [str(default)])[0]
        if not (raw.isascii() and raw.isdigit()):
            raise ApiError(400, "'limit' must be a positive number")
        return max(1, min(most, int(raw[:12])))

    @route("GET", "/status")
    def status(q, b):
        return aips.status()

    @route("GET", "/incidents")
    def incidents(q, b):
        st = q.get("status", [None])[0]
        items = [i for i in aips.engine.incidents.values() if st is None or i.status.value == st]
        return [{"id": i.id, "asset": i.asset_id, "category": i.category.value, "signal": i.signal,
                 "severity": i.severity.name, "status": i.status.value, "level": i.level.name,
                 "playbook": i.playbook, "opened_at": i.opened_at, "resolved_at": i.resolved_at,
                 "actions": len(i.actions), "root_cause_asset": i.root_cause_asset} for i in items]

    @route("GET", "/incidents/{id}")
    def incident(q, b, id):
        if id not in aips.engine.incidents:
            raise ApiError(404, "incident not found")
        return aips.incident_view(id)

    @route("POST", "/incidents/{id}/close")
    @human
    def close(q, b, id):
        need(b, "by", "resolution")
        if id not in aips.engine.incidents:
            raise ApiError(404, "incident not found")
        inc = aips.close_incident(id, b["by"], b["resolution"], bool(b.get("false_positive")))
        return {"id": inc.id, "status": inc.status.value}

    @route("GET", "/approvals")
    def approvals(q, b):
        return [{"id": a.id, "kind": a.request.kind, "target": a.request.target, "params": a.request.params,
                 "risk": a.request.risk.name, "reason": a.reason, "incident": a.request.incident_id,
                 "approvals_required": a.approvals_required, "approvers": a.approvers, "created_at": a.created_at}
                for a in aips.approvals.pending()]

    @route("POST", "/approvals/{id}/approve")
    @human
    def approve(q, b, id):
        need(b, "approver")
        ap = aips.approvals.get(id)
        if not people and ap is not None and ap.approvals_required > 1 and ap.approvers:
            raise ApiError(403, "this needs a second person, and everybody uses the same token: give each person their "
                                "own token under [api.people]")
        return aips.approve(id, b["approver"], b.get("note", ""))

    @route("POST", "/approvals/{id}/reject")
    @human
    def reject(q, b, id):
        need(b, "approver")
        return aips.reject(id, b["approver"], b.get("note", ""))

    @route("GET", "/valves")
    def valves(q, b):
        return aips.traffic.snapshot()

    @route("POST", "/killswitch")
    def killswitch(q, b):
        need(b, "by")
        if people and not b.get("engaged", True) and person(b["by"]) not in people:
            raise ApiError(403, "releasing the kill switch needs a personal token")
        aips.set_kill_switch(b.get("engaged", True), b["by"], b.get("reason", ""))
        return {"kill_switch": aips.policy.kill_switch}

    @route("POST", "/access-events")
    def access(q, b):
        need(b, "identity_id", "action", "resource")
        dec = aips.ingest_access(AccessEvent(b["identity_id"], b["action"], b["resource"],
                                             finite(b.get("ts") or aips.clock.now(), "ts"), b.get("source_ip"),
                                             bool(b.get("success", True)), b.get("session_id")))
        return {"allowed": dec.allowed, "risk": dec.risk, "reasons": dec.reasons,
                "finding": dec.finding.id if dec.finding else None}

    @route("POST", "/findings")
    def findings(q, b):
        need(b, "asset", "title")
        f = Finding(detector=f"external:{b.get('source', 'api')}", category=Category(b.get("category", "security")),
                    severity=Severity.parse(b.get("severity", "MEDIUM")),
                    confidence=finite(b.get("confidence", 0.7), "confidence", 0.0, 1.0), asset_id=b["asset"], title=b["title"],
                    description=b.get("description", ""), created_at=aips.clock.now(),
                    signal=b.get("signal", "external_alert"),
                    evidence=[Evidence("alert", b.get("source", "api"), dict(b), aips.clock.now())])
        aips.ingest_findings([f])
        return {"accepted": f.id}

    @route("POST", "/appeals")
    def appeal(q, b):
        need(b, "identity_id", "submitted_by", "reason")
        try:
            return aips.submit_appeal(b["identity_id"], b["submitted_by"], b["reason"])
        except ValueError as exc:
            raise ApiError(409, str(exc)) from exc

    @route("POST", "/appeals/{id}/review")
    @human
    def review(q, b, id):
        need(b, "reviewer")
        if "grant" not in b:
            raise ApiError(400, "missing field: grant")
        return aips.review_appeal(id, b["reviewer"], b["grant"], b.get("note", ""), b.get("allow_action"),
                                  b.get("allow_resource", "*"))

    @route("POST", "/baselines/{asset}")
    @human
    def baseline(q, b, asset):
        need(b, "approved_by")
        return aips.capture_baseline(asset, b["approved_by"])

    @route("GET", "/audit")
    def audit(q, b):
        return [r.__dict__ for r in aips.audit.records(q.get("prefix", [None])[0], limit(q, 100, 1000))]

    @route("GET", "/mesh")
    def mesh(q, b):
        return {"capabilities": aips.mesh.capabilities(), "stats": aips.mesh.snapshot(),
                "recent": aips.mesh.recent(limit(q, 50, 1000))}

    @route("POST", "/mesh/call")
    def mesh_call(q, b):
        need(b, "target", "capability")
        caps = {(c["layer"], c["capability"]): c for c in aips.mesh.capabilities()}
        cap = caps.get((b["target"], b["capability"]))
        if cap is None:
            raise ApiError(404, "unknown capability")
        if cap["mutating"] or b["capability"] == "escalate":
            raise ApiError(403, "only read-only capabilities can be called over the API")
        res = aips.mesh.call("api", b["target"], b["capability"], b.get("payload") or {})
        return {"ok": res.ok, "value": res.value, "error": res.error}

    @route("GET", "/experience")
    def experience(q, b):
        sig = q.get("signal", [None])[0]
        out = {"summary": aips.experience.summary()}
        if sig:
            out["strategies"] = aips.experience.strategy_stats(sig, q.get("asset", [None])[0])
            out["similar"] = aips.experience.similar(sig, q.get("asset", [None])[0], 10)
        return out

    @route("POST", "/agents/check")
    def agent_check(q, b):
        need(b, "agent", "tool")
        if not isinstance(b.get("args", {}), dict):
            raise ApiError(400, "args must be an object")
        d = aips.check_agent_call(ToolCall(str(b["agent"]), str(b["tool"]), dict(b.get("args") or {}),
                                           b.get("session"), b.get("cwd"), call_id=b.get("call_id")))
        return {"call_id": d.call_id, "verdict": d.verdict.value, "allowed": d.allowed, "risk": d.risk,
                "reasons": d.reasons, "checkpoints": d.checkpoints, "frozen": aips.agents.is_frozen(d.agent_id)}

    @route("POST", "/agents/result")
    def agent_result(q, b):
        need(b, "call_id")
        return aips.agent_result(str(b["call_id"]), bool(b.get("success", True)), b.get("output"))

    @route("GET", "/agents")
    def agents(q, b):
        return {"status": aips.agents.snapshot(),
                "recent": aips.agents.history(q.get("agent", [None])[0], limit(q, 50, 1000))}

    @route("POST", "/agents/{agent}/release")
    @human
    def agent_release(q, b, agent):
        need(b, "by")
        return aips.release_agent(agent, b["by"], b.get("reason", ""))

    @route("GET", "/audit/verify")
    def audit_verify(q, b):
        ok, bad, reason = aips.audit.verify()
        return {"ok": ok, "first_bad_seq": bad, "reason": reason}

    class Handler(BaseHTTPRequestHandler):
        server_version = "aips"
        sys_version = ""
        timeout = 30                                     # seconds of silence before a connection is dropped

        def log_message(self, fmt: str, *args: Any) -> None:  # route through logging
            log.info("%s %s", self.address_string(), fmt % args)

        def _send(self, status: int, payload: Any, ctype: str = "application/json") -> None:
            body = payload.encode() if isinstance(payload, str) else _encode(payload)
            self._send_raw(status, body, ctype)

        def _send_raw(self, status: int, body: bytes, ctype: str = "application/json") -> None:
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def _caller(self) -> str | None:
            """The person whose token this is, "" for the shared token, None for neither."""
            h = self.headers.get("Authorization", "")
            given = h[7:].encode() if h.startswith("Bearer ") else b""
            who = "" if hmac.compare_digest(given, token.encode()) else None
            for name, own in people.items():
                if hmac.compare_digest(given, own.encode()):
                    who = name
            return who

        def _dispatch(self, method: str) -> None:
            try:
                url = urlparse(self.path)
            except ValueError:
                return self._send(400, {"error": "bad address"})
            if method == "GET" and url.path == "/health":
                return self._send(200, {"ok": True})
            caller = self._caller()
            if caller is None:
                return self._send(401, {"error": "unauthorised"})
            if method == "GET" and url.path == "/metrics":
                with lock:
                    return self._send(200, aips.metrics_text(), "text/plain; version=0.0.4")
            body: dict[str, Any] = {}
            if method == "POST":
                length = self.headers.get("Content-Length") or "0"
                if not (length.isascii() and length.isdigit()):
                    return self._send(400, {"error": "bad Content-Length"})
                n = int(length[:20])
                if n > MAX_BODY:
                    return self._send(413, {"error": "body too large"})
                try:
                    body = json.loads(self.rfile.read(n) or b"{}", object_pairs_hook=_no_duplicates)
                    if not isinstance(body, dict):
                        raise ValueError("body must be a JSON object")
                    _check_types(body)
                    if caller:                           # the token says who this is; the body can't say otherwise
                        for k in NAME_FIELDS & set(body):
                            if body[k] and person(body[k]) != caller:
                                raise ApiError(403, f"this token belongs to {caller}, not to '{body[k][:80]}'")
                        body |= dict.fromkeys(NAME_FIELDS, caller)
                except ApiError as exc:
                    return self._send(exc.status, {"error": str(exc)})
                except RecursionError:
                    return self._send(400, {"error": "body is nested too deeply"})
                except json.JSONDecodeError:
                    return self._send(400, {"error": "body must be a JSON object"})
                except ValueError as exc:
                    return self._send(400, {"error": str(exc)})
            for m, pattern, fn in routes:
                if m != method:
                    continue
                params = match(pattern, url.path)
                if params is None:
                    continue
                if people and not caller and fn in human_only:
                    return self._send(403, {"error": "this decision needs a personal token (see [api.people])"})
                try:
                    if people and not caller and body.get("by") and person(body["by"]) in people:
                        raise ApiError(403, f"use the personal token of {person(body['by'])}")
                    with lock:                           # turn live objects into bytes before letting go of the lock
                        data = _encode(fn(parse_qs(url.query), body, **params))
                except ApiError as exc:
                    return self._send(exc.status, {"error": str(exc)})
                except (KeyError, ValueError) as exc:
                    return self._send(400, {"error": str(exc)})
                except Exception:  # noqa: BLE001 - answer the caller, keep the details in the log
                    log.exception("%s %s failed", method, url.path)
                    return self._send(500, {"error": "internal error"})
                return self._send_raw(200, data)
            return self._send(404, {"error": "not found"})

        def do_GET(self) -> None:  # noqa: N802
            self._dispatch("GET")

        def do_POST(self) -> None:  # noqa: N802
            self._dispatch("POST")

    return Handler


def serve(aips: AIPS, host: str, port: int, token: str, lock: threading.RLock | None = None,
          people: dict[str, str] | None = None) -> ThreadingHTTPServer:
    if not token or len(token) < 16:
        raise ValueError("API token must be at least 16 characters")
    lock = lock or threading.RLock()
    srv = ThreadingHTTPServer((host, port), make_handler(aips, token, lock, people))
    if not people and aips.config.policy.two_person_rule_for_high:
        log.warning("no personal tokens ([api.people]): HIGH-risk actions need two people and can't be approved over the API")
    t = threading.Thread(target=srv.serve_forever, name="aips-api", daemon=True)
    t.start()
    log.info("API listening on http://%s:%d", host, srv.server_address[1])
    return srv


__all__ = ["serve", "make_handler", "IncidentStatus"]
