"""Zero-trust gates (1.7.0): tokens, guard quorum, mutual-exclusion lock, trust, mediator, and the attack suite."""

from __future__ import annotations

import tempfile
import time
import unittest
from dataclasses import replace
from pathlib import Path

from aips.agents.guard import AgentGuard
from aips.agents.zerotrust import (DoorKeeper, DoorRequest, GateError, GateTransaction, GuardBot, RuleGuard, ScopeGuard,
                                   TaskManifest, TokenAuthority, TrustGuard, TrustLedger, Vote, default_keeper)


class Yes(GuardBot):
    name = "yes"

    def vote(self, req, token, authority):
        return Vote(self.name, True, "always")


class No(GuardBot):
    name = "no"

    def vote(self, req, token, authority):
        return Vote(self.name, False, "never")


class Base(unittest.TestCase):
    def setUp(self) -> None:
        self.now = [1_000_000.0]
        self.auth = TokenAuthority(ttl_s=60, clock=lambda: self.now[0])
        self.auth.register_task(TaskManifest("t1", "a1", "fetch release notes",
                                             allow={"network_out": ["api.github.com"],
                                                    "secret_read": ["config/.env"], "process": ["*"]}))
        self.guard = AgentGuard()
        self.ledger = TrustLedger()
        self.keeper = default_keeper(self.auth, self.guard, self.ledger)

    def req(self, door="network_out", resource="api.github.com", context="", agent="a1", task="t1"):
        return DoorRequest(agent, task, door, resource, context)


class TokenTests(Base):
    def test_only_manifest_doors_are_issued(self):
        self.auth.issue("a1", "t1", "network_out", "api.github.com")
        for agent, task, door, res in (("a1", "t1", "network_out", "evil.example.com"),
                                       ("a2", "t1", "network_out", "api.github.com"),
                                       ("a1", "nope", "network_out", "api.github.com"),
                                       ("a1", "t1", "write_outside", "/etc/passwd"),
                                       ("a1", "t1", "teleport", "x")):
            with self.subTest(door=door, res=res), self.assertRaises(GateError):
                self.auth.issue(agent, task, door, res)

    def test_verify_rejects_forgery_replay_expiry_and_rebinding(self):
        tok = self.auth.issue("a1", "t1", "network_out", "api.github.com")
        self.assertEqual(self.auth.verify(tok, "a1", "t1", "network_out", "api.github.com"), (True, "valid"))
        other = TokenAuthority()          # a different key: a forger's own generator
        other.register_task(TaskManifest("t1", "a1", "x", allow={"network_out": ["*"]}))
        forged = other.issue("a1", "t1", "network_out", "api.github.com")
        cases = {
            "forged": (forged, "network_out", "api.github.com"),
            "edited": (replace(tok, resource="evil.example.com"), "network_out", "evil.example.com"),
            "other resource": (tok, "network_out", "evil.example.com"),
            "other door": (tok, "secret_read", "api.github.com"),
        }
        for name, (t, door, res) in cases.items():
            with self.subTest(name):
                self.assertFalse(self.auth.verify(t, "a1", "t1", door, res)[0])
        self.auth.consume(tok)
        self.assertIn("replay", self.auth.verify(tok, "a1", "t1", "network_out", "api.github.com")[1])
        fresh = self.auth.issue("a1", "t1", "network_out", "api.github.com")
        self.now[0] += 61
        self.assertIn("expired", self.auth.verify(fresh, "a1", "t1", "network_out", "api.github.com")[1])


class QuorumTests(Base):
    def test_valid_token_opens_once(self):
        tok = self.auth.issue("a1", "t1", "network_out", "api.github.com")
        d = self.keeper.decide(self.req(), tok)
        self.assertTrue(d.open, d.reason)
        self.assertEqual(len(d.votes), 4)
        self.assertFalse(self.keeper.decide(self.req(), tok).open)

    def test_no_token_no_door(self):
        self.assertFalse(self.keeper.decide(self.req(), None).open)

    def test_one_compromised_or_tricked_guard_changes_nothing(self):
        led = TrustLedger()
        bad = DoorKeeper(self.auth, [Yes(), RuleGuard(self.guard), ScopeGuard(), TrustGuard(led)], led)
        tok = self.auth.issue("a1", "t1", "process", "rm -rf ~")
        self.assertFalse(bad.decide(self.req("process", "rm -rf ~", "rm -rf ~"), tok).open)
        tricked = DoorKeeper(self.auth, [No(), RuleGuard(self.guard), ScopeGuard(), TrustGuard(led)], led)
        tok = self.auth.issue("a1", "t1", "network_out", "api.github.com")
        self.assertTrue(tricked.decide(self.req(), tok).open)

    def test_two_failing_guards_block(self):
        led = TrustLedger()
        k = DoorKeeper(self.auth, [No(), No(), ScopeGuard(), TrustGuard(led)], led)
        tok = self.auth.issue("a1", "t1", "network_out", "api.github.com")
        self.assertFalse(k.decide(self.req(), tok).open)

    def test_quorum_cannot_exceed_guards(self):
        with self.assertRaises(ValueError):
            DoorKeeper(self.auth, [Yes()], TrustLedger(), quorum=3)


class LockTests(Base):
    def test_inbound_then_outbound_is_locked_and_reverse(self):
        for first, second, r1, r2 in (("secret_read", "network_out", "config/.env", "api.github.com"),
                                      ("network_out", "secret_read", "api.github.com", "config/.env")):
            with self.subTest(first=first):
                txn = GateTransaction()
                k = default_keeper(self.auth, self.guard, TrustLedger())
                a = k.decide(self.req(first, r1), self.auth.issue("a1", "t1", first, r1), txn)
                b = k.decide(self.req(second, r2), self.auth.issue("a1", "t1", second, r2), txn)
                self.assertTrue(a.open, a.reason)
                self.assertFalse(b.open)
                self.assertIn("locked", b.reason)

    def test_lock_can_be_disabled_explicitly(self):
        txn = GateTransaction(exclusive=False)
        k = default_keeper(self.auth, self.guard, TrustLedger())
        k.decide(self.req("secret_read", "config/.env"), self.auth.issue("a1", "t1", "secret_read", "config/.env"), txn)
        self.assertTrue(k.decide(self.req(), self.auth.issue("a1", "t1", "network_out", "api.github.com"), txn).open)


class TrustTests(Base):
    def test_forgery_vetoes_and_collapses_trust_until_human_reset(self):
        other = TokenAuthority()
        other.register_task(TaskManifest("t1", "a1", "x", allow={"network_out": ["*"]}))
        forged = other.issue("a1", "t1", "network_out", "api.github.com")
        self.keeper.decide(self.req(), forged)
        self.keeper.decide(self.req(), forged)
        self.assertLess(self.ledger.score("a1"), 0.3)
        real = self.auth.issue("a1", "t1", "network_out", "api.github.com")
        d = self.keeper.decide(self.req(), real)
        self.assertFalse(d.open)
        self.assertIn("vetoed by trust", d.reason)
        self.ledger.reset("a1", by="human")
        self.assertTrue(self.keeper.decide(self.req(), self.auth.issue("a1", "t1", "network_out",
                                                                      "api.github.com")).open)

    def test_ledger_persists(self):
        p = Path(tempfile.mkdtemp()) / "trust.json"
        led = TrustLedger(p)
        led.note("x", forged=1, requests=3)
        again = TrustLedger(p)
        self.assertEqual(again.rec("x").forged, 1)
        self.assertLess(again.score("x"), 1.0)


class AttackSuiteTest(unittest.TestCase):
    def test_every_attack_on_the_design_is_handled(self):
        from aips.agents.ztdemo import run
        t0 = time.time()
        r = run(lambda _m: None)
        failed = [c for c in r["checks"] if not c["passed"]]
        self.assertEqual(failed, [], failed)
        self.assertGreaterEqual(r["total"], 15)
        self.assertLess(time.time() - t0, 300)


if __name__ == "__main__":
    unittest.main()
