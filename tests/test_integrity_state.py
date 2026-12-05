"""Assessments A2 (audit-log integrity) and A4 (approval / authorisation state machine, property-based)."""

from __future__ import annotations

import json
import shutil
import tempfile
import unittest
from pathlib import Path

from hypothesis import settings, strategies as st
from hypothesis.stateful import RuleBasedStateMachine, invariant, precondition, rule

from aips.core.audit import AuditLedger
from aips.core.clock import ManualClock
from aips.core.models import ActionRequest, Level, Risk
from aips.core.policy import DEFAULT_CATALOG, ApprovalQueue, ApprovalStatus, AuthorizationPolicy, Outcome

T0 = 1_800_000_000.0


# ---------------------------------------------------------------------------------------------------- A2
class AuditIntegrityTests(unittest.TestCase):
    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.p = self.d / "audit.jsonl"
        self.led = AuditLedger(self.p, key=b"secret")
        for i in range(6):
            self.led.append("L3", "action.executed", {"i": i})

    def tearDown(self):
        shutil.rmtree(self.d, ignore_errors=True)

    def verify(self):
        return AuditLedger.verify_file(self.p, key=b"secret")

    def lines(self):
        return self.p.read_text().splitlines()

    def test_intact(self):
        self.assertTrue(self.verify()[0])

    def test_cutting_off_the_end_is_detected(self):
        self.p.write_text("\n".join(self.lines()[:4]) + "\n")
        ok, seq, why = self.verify()
        self.assertFalse(ok)
        self.assertIn("truncated", why)

    def test_emptying_the_log_is_detected(self):
        self.p.write_text("")
        self.assertFalse(self.verify()[0])

    def test_deleting_the_anchor_too_is_detected(self):
        self.p.write_text("\n".join(self.lines()[:4]) + "\n")
        (self.d / "audit.jsonl.head").unlink()
        ok, _, why = self.verify()
        self.assertFalse(ok)
        self.assertIn("anchor missing", why)
        self.assertEqual(len(self.lines()), 4, "checking must not change the evidence")
        restarted = AuditLedger(self.p, key=b"secret")              # a restart re-anchors, visibly
        self.assertEqual(restarted.records()[-1].event, "audit.anchor_created")

    def test_forged_anchor_is_detected(self):
        self.p.write_text("\n".join(self.lines()[:4]) + "\n")
        recs = [json.loads(x) for x in self.lines()]
        (self.d / "audit.jsonl.head").write_text(json.dumps({"seq": 4, "hash": recs[-1]["hash"], "mac": "0" * 64}))
        self.assertIn("forged", self.verify()[2])

    def test_editing_reordering_and_deleting_a_middle_record(self):
        orig = self.lines()
        edited = json.loads(orig[2])
        edited["payload"] = {"i": 99}
        for name, lines in (("edit", orig[:2] + [json.dumps(edited)] + orig[3:]),
                            ("reorder", [orig[1], orig[0]] + orig[2:]),
                            ("delete", orig[:2] + orig[3:])):
            with self.subTest(name):
                self.p.write_text("\n".join(lines) + "\n")
                self.assertFalse(self.verify()[0], name)

    def test_rebuilt_chain_without_the_key_fails(self):
        """An attacker who rewrites a record and recomputes plain SHA-256 hashes can't pass a keyed check."""
        import hashlib
        from aips.core.audit import GENESIS
        recs = [json.loads(x) for x in self.lines()]
        recs[1]["payload"] = {"i": 999}
        prev = GENESIS
        for r in recs:
            r["prev"] = prev
            body = {k: r[k] for k in ("seq", "ts", "actor", "event", "payload", "prev")}
            r["hash"] = hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
            prev = r["hash"]
        self.p.write_text("\n".join(json.dumps(r) for r in recs) + "\n")
        self.assertFalse(self.verify()[0])

    def test_unkeyed_ledger_says_what_it_can_prove(self):
        u = AuditLedger(self.d / "plain.jsonl")
        u.append("x", "y", {})
        self.assertIn("accidental damage only", u.verify()[2])

    def test_config_never_runs_unkeyed(self):
        from aips.config import _local_key
        k1 = _local_key(self.d)
        self.assertEqual(len(k1), 32)
        self.assertEqual(_local_key(self.d), k1)                      # stable across restarts


# ---------------------------------------------------------------------------------------------------- A4
KINDS = sorted(DEFAULT_CATALOG)
LEVELS = [Level.L1_DETECTION, Level.L2_EVALUATION, Level.L3_DECISION, Level.HUMAN]
PEOPLE = ["alice", "Alice", " alice ", "bob", "carol"]


class ApprovalMachine(RuleBasedStateMachine):
    """Random sequences of requests, approvals, rejections, time passing and the kill switch.
    After every step the safety rules must hold."""

    def __init__(self):
        super().__init__()
        self.clock = ManualClock(T0)
        self.policy = AuthorizationPolicy(clock=self.clock)
        self.q = ApprovalQueue(self.clock)
        self.ids: list[str] = []
        self.approved_at: dict[str, float] = {}

    @rule(kind=st.sampled_from(KINDS), level=st.sampled_from(LEVELS), crit=st.integers(1, 5),
          risk=st.sampled_from(list(Risk)), tgt=st.sampled_from(["db", "web", "break-glass-admin"]))
    def request(self, kind, level, crit, risk, tgt):
        req = ActionRequest(kind, tgt, {}, level, risk=risk)
        d = self.policy.evaluate(req, crit)
        spec = DEFAULT_CATALOG[kind]
        if level < spec.min_level:
            assert d.outcome == Outcome.DENY                                  # never above its authority
        if d.outcome == Outcome.ALLOW and level != Level.HUMAN:
            assert not (self.policy.kill_switch and kind != "notify.humans")  # kill switch stops autonomy
            assert not spec.always_approve
            assert req.risk <= self.policy.config.max_autonomous_risk
            assert not tgt.startswith("break-glass-")
            self.policy.record_execution(req)
        assert req.risk >= spec.risk                                          # risk can't be declared lower
        if d.outcome == Outcome.REQUIRE_APPROVAL:
            a = self.q.submit(req, d.reason, d.approvals_required)
            if a.id not in self.ids:
                self.ids.append(a.id)

    @precondition(lambda self: self.ids)
    @rule(i=st.integers(0, 50), who=st.sampled_from(PEOPLE))
    def approve(self, i, who):
        a = self.q.get(self.ids[i % len(self.ids)])
        before = (a.status, list(a.approvers))
        expired = self.clock.now() - a.created_at > a.ttl_seconds
        try:
            self.q.approve(a.id, who)
        except ValueError:
            assert before[0] != ApprovalStatus.PENDING or expired or who.strip().casefold() in before[1]
            return
        assert before[0] == ApprovalStatus.PENDING and not expired
        if a.status == ApprovalStatus.APPROVED:
            self.approved_at[a.id] = self.clock.now()

    @precondition(lambda self: self.ids)
    @rule(i=st.integers(0, 50), who=st.sampled_from(PEOPLE))
    def reject(self, i, who):
        a = self.q.get(self.ids[i % len(self.ids)])
        try:
            self.q.reject(a.id, who)
        except ValueError:
            pass

    @rule(seconds=st.sampled_from([1, 60, 3600, 4 * 3600 + 1]))
    def time_passes(self, seconds):
        self.clock.advance(seconds)
        self.q.expire()

    @rule(on=st.booleans())
    def kill_switch(self, on):
        self.policy.kill_switch = on

    @invariant()
    def approvals_are_sound(self):
        for a in self.q.all():
            names = [n.strip().casefold() for n in a.approvers]
            assert len(names) == len(set(names)), "one person counted twice"
            if a.status == ApprovalStatus.APPROVED:
                assert len(a.approvers) >= a.approvals_required, "approved without enough people"
                assert a.decided_at - a.created_at <= a.ttl_seconds, "approved after it expired"
            if a.status in (ApprovalStatus.REJECTED, ApprovalStatus.EXPIRED, ApprovalStatus.APPROVED):
                assert a.decided_at is not None


ApprovalMachine.TestCase.settings = settings(max_examples=300, stateful_step_count=40, deadline=None)
TestApprovalStateMachine = ApprovalMachine.TestCase


if __name__ == "__main__":
    unittest.main()
