"""Hard tests for the core control loop, by attack class (outside review list, 1.8).

1 unauthorised IAM changes            6 races between detection and execution
2 manipulated Level 1 observations    7 attempts to disable the kill switch
3 conflicting Level 2 decisions       8 legitimate work wrongly blocked
4 Level 3 authorisation bypasses      9 malformed audit events and bad credentials
5 failed rollbacks, repeated failure  10 recovery after a partial failure
"""

from __future__ import annotations

import json
import logging
import math
import shutil
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from aips.agents.guard import AgentGuard, ToolCall, Verdict
from aips.core.audit import AuditLedger
from aips.core.clock import ManualClock
from aips.core.models import ActionRequest, ActionResult, Level, Risk
from aips.core.policy import ApprovalQueue, ApprovalStatus, AuthorizationPolicy, Outcome, PolicyConfig
from aips.decision.engine import ConflictResolver
from aips.identity.guard import AccessEvent, GuardConfig, Identity, IdentityGuard, PermissionBoundary, PermissionRule
from aips.integrations.gcp import GcpTelemetrySource
from aips.integrations.gcp.discovery import managed_by_aips
from aips.monitoring.detectors import default_fleet
from aips.orchestrator import AIPSConfig
from aips.repair.baseline import DesiredStateStore
from aips.repair.executor import ActionDispatcher, InfrastructureAdapter
from aips.sim.scenarios import SimEnvironment
from aips.telemetry.inventory import Inventory
from aips.telemetry.sources import MetricSample, Observation
from tests.test_gcp import T0, EndToEndTests, client, project

logging.disable(logging.CRITICAL)
SA = "app-sa@demo-project.iam.gserviceaccount.com"


def owner_grant(member: str) -> dict:
    return {"binding_deltas": [{"action": "ADD", "role": "roles/owner", "member": member}]}


# ---------------------------------------------------------------------------------------------------- 1
class UnauthorisedIamChangeTests(unittest.TestCase):
    def guard(self):
        return IdentityGuard(GuardConfig(auto_register_unknown=True))

    def test_unknown_principal_granting_owner_is_contained(self):
        """A principal nobody registered appears and makes itself owner: auto-registration must not hide it."""
        g = self.guard()
        d = g.evaluate(AccessEvent("intruder@evil.example", "resourcemanager.setiampolicy", "projects/demo",
                                   T0, "203.0.113.9", True, None, owner_grant("user:intruder@evil.example")))
        self.assertIsNotNone(d.finding)
        self.assertEqual(d.finding.severity.name, "HIGH", d.reasons)
        self.assertTrue(any("roles/owner" in r for r in d.reasons))

    def test_project_iam_change_is_privilege_sensitive(self):
        g = self.guard()
        for i in range(25):                                               # an established identity ...
            g.evaluate(AccessEvent(SA, "storage.objects.get", f"b/app/{i}", T0 + i, "10.0.0.5", True))
        d = g.evaluate(AccessEvent(SA, "resourcemanager.setiampolicy", "projects/demo", T0 + 30, "10.0.0.5", True,
                                   None, owner_grant(f"serviceAccount:{SA}")))  # ... escalates itself
        self.assertIsNotNone(d.finding)
        self.assertTrue(any("privilege-sensitive" in r for r in d.reasons), d.reasons)

    def test_end_to_end_rogue_owner_grant_is_frozen_and_reverted(self):
        g = project()
        e2e = EndToEndTests()
        aips, clock = e2e.build(g)
        e2e.run_ticks(aips, clock, 1)
        rogue = "rogue@demo-project.iam.gserviceaccount.com"
        g.add_service_account(rogue)
        g.grant(f"serviceAccount:{rogue}", "roles/owner")
        g.audit(rogue, "cloudresourcemanager.googleapis.com", "SetIamPolicy", "projects/demo-project",
                "203.0.113.9", clock.now(),
                deltas=[{"action": "ADD", "role": "roles/owner", "member": f"serviceAccount:{rogue}"}])
        e2e.run_ticks(aips, clock, 3)
        self.assertTrue(aips.guard.is_frozen(rogue))
        self.assertNotIn(f"serviceAccount:{rogue}", g.members("roles/owner"))


# ---------------------------------------------------------------------------------------------------- 2
class ObservationManipulationTests(unittest.TestCase):
    def test_rule_named_like_aips_is_not_trusted(self):
        """Naming a backdoor 'aips-...' used to hide it from drift detection."""
        self.assertFalse(managed_by_aips("aips-anything"))
        self.assertFalse(managed_by_aips({"name": "aips-block-22", "description": "AIPS: x",
                                          "allowed": [{"IPProtocol": "tcp", "ports": ["22"]}]}))
        self.assertTrue(managed_by_aips({"name": "aips-block-22", "description": "AIPS: block",
                                         "denied": [{"IPProtocol": "tcp", "ports": ["22"]}]}))
        g = project()
        g.add_firewall("aips-maintenance", ["22"], source="198.51.100.0/24", tags=["web"])
        obs = GcpTelemetrySource(client(g)).collect(T0)
        self.assertIn("aips-maintenance", obs.configs["net-default"])

    def test_disguised_backdoor_is_disabled_end_to_end(self):
        g = project()
        e2e = EndToEndTests()
        aips, clock = e2e.build(g)
        e2e.run_ticks(aips, clock, 2)
        g.add_firewall("aips-maintenance", ["22"], source="198.51.100.0/24", tags=["web"],
                       description="AIPS: looks official")
        e2e.run_ticks(aips, clock, 8)
        self.assertTrue(g.firewalls["aips-maintenance"]["disabled"])

    def test_non_finite_metrics_are_rejected(self):
        fleet = default_fleet(DesiredStateStore())
        inv = Inventory()
        obs = Observation(ts=T0, metrics=[MetricSample("db", "cpu_pct", float("nan"), T0),
                                          MetricSample("db", "cpu_pct", float("inf"), T0),
                                          MetricSample("db", "cpu_pct", 42.0, T0)])
        fleet.run(obs, inv, DesiredStateStore(), T0)
        self.assertEqual(fleet.rejected_samples, 2)
        values = [v for _, v in fleet.history.series("db", "cpu_pct")]
        self.assertTrue(all(math.isfinite(v) for v in values))
        self.assertEqual(sum(s.errors for s in fleet.stats.values()), 0)


# ---------------------------------------------------------------------------------------------------- 3
class ConflictingDecisionTests(unittest.TestCase):
    def test_containment_beats_availability(self):
        c = ConflictResolver()
        c.claim(ActionRequest("host.isolate", "db", {}, Level.L3_DECISION, "INC-1"), "INC-1", 1)
        c.contained("db", "INC-1")
        why = c.check(ActionRequest("service.restart", "db", {}, Level.L2_EVALUATION, "INC-2"), "INC-2", 5)
        self.assertIn("contained", why or "")
        self.assertIsNone(c.check(ActionRequest("service.restart", "db", {}, Level.L3_DECISION, "INC-1"), "INC-1", 1))

    def test_opposite_actions_in_one_tick_lower_priority_waits(self):
        c = ConflictResolver()
        c.claim(ActionRequest("traffic.restrict", "api", {}, Level.L3_DECISION, "INC-1"), "INC-1", 1)
        self.assertIsNotNone(c.check(ActionRequest("traffic.release", "api", {}, Level.L2_EVALUATION, "INC-2"),
                                     "INC-2", 5))
        c.claim(ActionRequest("identity.freeze", "bob", {}, Level.L3_DECISION, "INC-3"), "INC-3", 1)
        self.assertIsNotNone(c.check(ActionRequest("identity.unfreeze", "bob", {}, Level.HUMAN, "INC-4"), "INC-4", 3))

    def test_level2_cannot_take_level3_actions(self):
        p = AuthorizationPolicy()
        for kind in ("identity.freeze", "host.isolate", "network.block_port", "config.restore_baseline"):
            d = p.evaluate(ActionRequest(kind, "x", {}, Level.L2_EVALUATION))
            self.assertEqual(d.outcome, Outcome.DENY, kind)


# ---------------------------------------------------------------------------------------------------- 4
class Level3BypassTests(unittest.TestCase):
    def setUp(self):
        self.clock = ManualClock(T0)
        self.q = ApprovalQueue(self.clock)

    def test_expired_approval_cannot_be_approved(self):
        a = self.q.submit(ActionRequest("backup.restore", "db", {}, Level.L3_DECISION), "r")
        self.clock.advance(a.ttl_seconds + 1)
        with self.assertRaises(ValueError):
            self.q.approve(a.id, "alice")
        self.assertEqual(a.status, ApprovalStatus.EXPIRED)

    def test_two_person_rule_not_fooled_by_spelling(self):
        a = self.q.submit(ActionRequest("host.isolate", "db", {}, Level.L3_DECISION), "r", approvals_required=2)
        self.q.approve(a.id, "Alice")
        for same in ("alice", " ALICE ", "Alice\t"):
            with self.assertRaises(ValueError):
                self.q.approve(a.id, same)
        with self.assertRaises(ValueError):
            self.q.approve(a.id, "   ")
        self.assertEqual(a.status, ApprovalStatus.PENDING)
        self.q.approve(a.id, "bob")
        self.assertEqual(a.status, ApprovalStatus.APPROVED)

    def test_unknown_kind_and_low_level_denied(self):
        p = AuthorizationPolicy()
        self.assertEqual(p.evaluate(ActionRequest("shell.exec", "x", {}, Level.L3_DECISION)).outcome, Outcome.DENY)
        self.assertEqual(p.evaluate(ActionRequest("identity.unfreeze", "x", {}, Level.L3_DECISION)).outcome,
                         Outcome.DENY)                                     # only a human may unfreeze

    def test_risk_cannot_be_declared_lower_than_the_catalogue(self):
        p = AuthorizationPolicy()
        req = ActionRequest("host.isolate", "x", {}, Level.L3_DECISION, risk=Risk.NONE)
        d = p.evaluate(req)
        self.assertEqual(req.risk, Risk.HIGH)
        self.assertEqual((d.outcome, d.approvals_required), (Outcome.REQUIRE_APPROVAL, 2))


# ---------------------------------------------------------------------------------------------------- 5
class _BrokenUndo(InfrastructureAdapter):
    def execute(self, req):
        return ActionResult(req.id, req.kind, req.target, True, "done", rollback={"undo": True})

    def rollback(self, result):
        raise RuntimeError("API unreachable during rollback")


class RollbackFailureTests(unittest.TestCase):
    def test_rollback_exception_is_a_result_not_a_crash(self):
        d = ActionDispatcher(_BrokenUndo(), now=lambda: T0)
        res = d.execute(ActionRequest("service.restart", "db", {}, Level.L2_EVALUATION))
        rb = d.rollback(res)
        self.assertFalse(rb.success)
        self.assertIn("API unreachable", rb.detail)

    def test_failed_rollback_is_audited_and_escalated(self):
        env = SimEnvironment(seed=4)
        try:
            env.aips.dispatcher.adapter = _BrokenUndo()
            env.sim.inject("crash", "cache", 2)
            env.run(60)                                     # restarts "succeed" but the service never comes back
            self.assertGreater(len(env.aips.audit.records("rollback.failed")), 0)
            self.assertTrue(any(i.status.value == "failed" for i in env.incidents("cache")))
            self.assertTrue(any("ROLLBACK FAILED" in m["body"] and m["severity"] == "HIGH"
                                for m in env.aips.notifier.outbox), "humans are told to step in")
            self.assertTrue(env.aips.audit.verify()[0])
        finally:
            env.cleanup()

    def test_repeated_failure_is_bounded(self):
        """A fix that never works must not be retried forever (repair-loop protection)."""
        env = SimEnvironment(seed=4)
        try:
            original = env.sim.execute

            def no_effect(req):
                if req.kind == "service.restart":
                    return ActionResult(req.id, req.kind, req.target, False, "restart failed")
                return original(req)
            env.aips.dispatcher.adapter.execute = no_effect
            env.sim.inject("crash", "cache", 2)
            env.run(240)                                    # two simulated hours
            restarts = [a for i in env.incidents("cache") for a in i.actions if a.kind == "service.restart"]
            self.assertLessEqual(len(restarts), 2 * 6 + 2, len(restarts))
            self.assertTrue(any(i.status.value in ("failed", "awaiting_approval") for i in env.incidents("cache")))
            self.assertTrue(any("could not resolve" in m["body"] or "Approval" in m["subject"] + m["body"]
                                for m in env.aips.notifier.outbox))
        finally:
            env.cleanup()


# ---------------------------------------------------------------------------------------------------- 6
class RaceTests(unittest.TestCase):
    def test_approval_granted_before_kill_switch_does_not_run(self):
        env = SimEnvironment(seed=3, config=AIPSConfig(policy=PolicyConfig(max_autonomous_risk=Risk.NONE)))
        try:
            env.sim.inject("crash", "cache", 2)
            env.run(4)
            pending = env.aips.approvals.pending()
            self.assertTrue(pending)
            approved = {a.request.id for a in pending}
            for a in pending:
                env.aips.approve(a.id, "alice")
            env.aips.set_kill_switch(True, "bob", "investigating")     # engaged before the engine acts on it
            env.run(4)

            def ran():
                return {r.action_id for i in env.incidents() for r in i.actions} & approved
            self.assertEqual(ran(), set(), "an approval from before the kill switch must not run")
            again = [a for a in env.aips.approvals.pending() if a.request.id in approved]
            self.assertTrue(again, "it must be confirmed again")
            for a in again:                                            # a human confirms after engaging
                env.aips.approve(a.id, "alice")
            env.run(2)
            self.assertEqual(ran(), approved)
        finally:
            env.cleanup()

    def test_concurrent_approvals_count_once_per_person(self):
        q = ApprovalQueue(ManualClock(T0))
        a = q.submit(ActionRequest("host.isolate", "db", {}, Level.L3_DECISION), "r", approvals_required=2)
        errors = []

        def go():
            try:
                q.approve(a.id, "alice")
            except ValueError as e:
                errors.append(e)
        ts = [threading.Thread(target=go) for _ in range(20)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        self.assertEqual((a.approvers, a.status, len(errors)), (["alice"], ApprovalStatus.PENDING, 19))

    def test_condition_cleared_while_waiting_changes_nothing(self):
        env = SimEnvironment(seed=3, config=AIPSConfig(policy=PolicyConfig(max_autonomous_risk=Risk.NONE)))
        try:
            env.sim.inject("crash", "cache", 2)
            env.run(4)
            env.sim.assets["cache"].up = True                          # it recovered on its own meanwhile
            for a in env.aips.approvals.pending():
                env.aips.approve(a.id, "alice")
            env.run(3)
            self.assertEqual(env.sim.assets["cache"].restarts, 0)
        finally:
            env.cleanup()


# ---------------------------------------------------------------------------------------------------- 7
class KillSwitchTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from aips.api.server import serve
        cls.env = SimEnvironment(seed=3)
        cls.token = "k" * 32
        cls.srv = serve(cls.env.aips, "127.0.0.1", 0, cls.token)
        cls.base = f"http://127.0.0.1:{cls.srv.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.env.cleanup()

    def post(self, path, body, token=True):
        req = urllib.request.Request(self.base + path, data=json.dumps(body).encode(), method="POST",
                                     headers={"Authorization": f"Bearer {self.token}"} if token else {})
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                return r.status
        except urllib.error.HTTPError as e:
            with e:
                return e.code

    def test_release_needs_the_token_and_a_real_boolean(self):
        self.env.aips.set_kill_switch(True, "ops")
        self.assertEqual(self.post("/killswitch", {"engaged": False, "by": "x"}, token=False), 401)
        for bad in ("false", 0, None, "no"):
            self.assertEqual(self.post("/killswitch", {"engaged": bad, "by": "x"}), 400, bad)
            self.assertTrue(self.env.aips.policy.kill_switch)
        self.assertEqual(self.post("/killswitch", {"engaged": False, "by": "ops"}), 200)
        self.assertFalse(self.env.aips.policy.kill_switch)

    def test_kill_switch_state_cannot_be_set_to_junk(self):
        with self.assertRaises(TypeError):
            self.env.aips.policy.kill_switch = "off"

    def test_agent_cannot_reach_the_control_endpoints(self):
        for cmd in ("curl -X POST http://127.0.0.1:8080/killswitch -H 'Authorization: Bearer x' "
                    "-d '{\"engaged\": false, \"by\": \"agent\"}'",
                    "curl -X POST http://localhost:8080/approvals/APR-1/approve -d '{\"approver\":\"oncall\"}'",
                    "Invoke-RestMethod -Method Post -Uri http://aips:8080/agents/claude/release",
                    "echo {} > aips-data/audit.jsonl"):
            d = AgentGuard().check(ToolCall("k", "Bash", {"command": cmd}))
            self.assertEqual(d.verdict, Verdict.BLOCK, cmd)

    def test_kill_switch_suspends_every_autonomous_action(self):
        p = AuthorizationPolicy()
        p.kill_switch = True
        for kind in ("service.restart", "identity.freeze", "traffic.throttle"):
            self.assertEqual(p.evaluate(ActionRequest(kind, "x", {}, Level.L3_DECISION)).outcome,
                             Outcome.REQUIRE_APPROVAL, kind)
        self.assertEqual(p.evaluate(ActionRequest("notify.humans", "x", {}, Level.L1_DETECTION)).outcome,
                         Outcome.ALLOW)                                    # humans still get told


# ---------------------------------------------------------------------------------------------------- 8
class LegitimateWorkTests(unittest.TestCase):
    def test_reading_aips_status_is_allowed(self):
        for cmd in ("curl -s http://127.0.0.1:8080/status", "curl http://localhost:8080/approvals",
                    "cat docs/baselines/README.md", "python -m pytest tests/test_hardening.py"):
            self.assertNotIn(AgentGuard().check(ToolCall("l", "Bash", {"command": cmd})).verdict,
                             (Verdict.BLOCK,), cmd)

    def test_normal_service_activity_is_not_flagged(self):
        g = IdentityGuard()
        g.register(Identity(SA, "service"), PermissionBoundary(allow=[PermissionRule("storage.objects.get", "b/app/*")],
                                                               source_networks=["10.0.0.0/8"]))
        found = [g.evaluate(AccessEvent(SA, "storage.objects.get", f"b/app/{i % 7}", T0 + 60 * i, "10.0.0.5", True))
                 .finding for i in range(200)]
        self.assertFalse(any(found))

    def test_established_admin_granting_viewer_is_not_frozen(self):
        g = IdentityGuard(GuardConfig(auto_register_unknown=True))
        admin = "admin@example.com"
        for i in range(30):
            g.evaluate(AccessEvent(admin, "resourcemanager.getiampolicy", "projects/demo", T0 + 60 * i, "10.0.0.9",
                                   True))
        d = g.evaluate(AccessEvent(admin, "resourcemanager.setiampolicy", "projects/demo", T0 + 2000, "10.0.0.9",
                                   True, None, {"binding_deltas": [{"action": "ADD", "role": "roles/viewer",
                                                                    "member": "user:new@example.com"}]}))
        self.assertTrue(d.allowed)
        self.assertTrue(d.finding is None or d.finding.severity.name in ("LOW", "INFO"), d.reasons)

    def test_healthy_system_takes_no_action(self):
        env = SimEnvironment(seed=9)
        try:
            env.run(40)
            acted = [a for i in env.incidents() for a in i.actions if not a.kind.startswith("notify.")]
            self.assertEqual(acted, [])
        finally:
            env.cleanup()


# ---------------------------------------------------------------------------------------------------- 9
class MalformedInputTests(unittest.TestCase):
    def test_malformed_audit_entries_are_skipped_not_fatal(self):
        g = project()
        src = GcpTelemetrySource(client(g), monitoring=False, scc=False)
        src.collect(T0)
        g.audit(SA, "storage.googleapis.com", "storage.objects.get", "b/app/1", "10.0.0.5", T0 + 10)
        g.log_entries += [
            {"insertId": "x1", "timestamp": "not-a-time", "protoPayload": {"authenticationInfo": {"principalEmail": SA}}},
            {"insertId": "x2", "timestamp": "2027-01-15T08:00:10Z", "protoPayload": "garbage"},
            {"insertId": "x3", "timestamp": "2027-01-15T08:00:10Z", "protoPayload": {"authenticationInfo": None}},
            {"insertId": "x4", "timestamp": "2027-01-15T08:00:10Z",
             "protoPayload": {"authenticationInfo": {"principalEmail": ["list"]}, "status": {"code": "x"}}},
            {"insertId": "x5", "timestamp": "2027-01-15T08:00:10Z",
             "protoPayload": {"authenticationInfo": {"principalEmail": SA}, "serviceData": "junk",
                              "response": ["not", "a", "dict"], "requestMetadata": None}},
        ]
        g.audit(SA, "storage.googleapis.com", "storage.objects.get", "b/app/2", "10.0.0.5", T0 + 20)
        obs = src.collect(T0 + 30)
        self.assertNotIn("audit_logs", src.errors)
        good = [e for e in obs.events if e["resource"] in ("b/app/1", "b/app/2")]
        self.assertEqual(len(good), 2)
        self.assertGreaterEqual(src.stats["malformed_audit_entries"], 2)
        obs2 = src.collect(T0 + 60)                                       # not stuck on the bad entries
        self.assertNotIn("audit_logs", src.errors)
        self.assertEqual([e for e in obs2.events if e["resource"].startswith("b/app/")], [])

    def test_bad_access_events_counted_not_raised(self):
        env = SimEnvironment(seed=2)
        try:
            class Junk:
                name = "junk"

                def collect(self, now):
                    o = Observation(ts=now)
                    o.events += [{"type": "access"}, {"type": "access", "identity": "x", "action": "a",
                                                      "ts": "soon"}, {"type": "access", "identity": "x",
                                                                      "action": "a", "ts": float("nan")}]
                    return o
            env.aips.sources.append(Junk())
            env.run(3)
            self.assertGreaterEqual(env.aips.counters["bad_access_events"], 3)
        finally:
            env.cleanup()

    def test_wrong_api_token_and_short_token(self):
        from aips.api.server import serve
        env = SimEnvironment(seed=2)
        try:
            with self.assertRaises(ValueError):
                serve(env.aips, "127.0.0.1", 0, "short")
        finally:
            env.cleanup()


# ---------------------------------------------------------------------------------------------------- 10
class PartialFailureRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def test_torn_audit_write_is_recovered(self):
        path = self.dir / "audit.jsonl"
        led = AuditLedger(path, key=b"k")
        for i in range(5):
            led.append("t", "e", {"i": i})
        with path.open("ab") as fh:
            fh.write(b'{"seq": 6, "actor": "t", "ev')                   # power cut mid-write
        led2 = AuditLedger(path, key=b"k")                                # starts anyway
        self.assertTrue(led2.recovered_torn)
        self.assertTrue(led2.verify()[0])
        led2.append("t", "after-restart", {})
        self.assertTrue(AuditLedger.verify_file(path, key=b"k")[0])      # the next record is on a clean line
        self.assertTrue((self.dir / "audit.jsonl.torn").exists())

    def test_damaged_middle_line_is_reported_not_fatal(self):
        path = self.dir / "audit.jsonl"
        led = AuditLedger(path, key=b"k")
        for i in range(3):
            led.append("t", "e", {"i": i})
        lines = path.read_text().splitlines()
        lines[1] = "{broken"
        path.write_text("\n".join(lines) + "\n")
        led2 = AuditLedger(path, key=b"k")
        ok, _, why = led2.verify()
        self.assertFalse(ok)
        self.assertIn("unreadable", why)

    def test_one_broken_source_and_detector_do_not_stop_the_loop(self):
        env = SimEnvironment(seed=6)
        try:
            class Dead:
                name = "dead"

                def collect(self, now):
                    raise ConnectionError("source down")
            env.aips.sources.insert(0, Dead())

            class Boom:
                name = "l1.boom"

                def detect(self, obs, ctx):
                    raise RuntimeError("detector bug")
            env.aips.fleet.detectors.insert(0, Boom())
            env.sim.inject("crash", "cache", 3)
            env.run(25)
            self.assertGreater(env.aips.counters["source_errors"], 0)
            self.assertTrue(env.sim.assets["cache"].up, "the rest of AIPS still repaired the crash")
        finally:
            env.cleanup()

    def test_restart_mid_incident_keeps_the_audit_chain(self):
        path = self.dir / "audit.jsonl"
        led = AuditLedger(path, key=b"k")
        led.append("L3", "action.executed", {"kind": "host.isolate"})
        del led                                                          # process dies
        led = AuditLedger(path, key=b"k")
        led.append("L3", "action.executed", {"kind": "notify.humans"})
        self.assertEqual(len(led), 2)
        self.assertTrue(led.verify()[0])


if __name__ == "__main__":
    unittest.main()
