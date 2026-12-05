"""Assessment A3: attacks on the control-plane HTTP API (OWASP API Top 10 style), against a real server."""

from __future__ import annotations

import http.client
import json
import logging
import statistics
import threading
import time
import unittest

from aips.api.server import serve
from aips.core.models import Risk
from aips.core.policy import PolicyConfig
from aips.orchestrator import AIPSConfig
from aips.sim.scenarios import SimEnvironment

logging.disable(logging.CRITICAL)
OP, ALICE, BOB = "o" * 32, "a" * 32, "b" * 32


class _Server(unittest.TestCase):
    humans: dict | None = None

    @classmethod
    def setUpClass(cls):
        cls.env = SimEnvironment(seed=3, config=AIPSConfig(policy=PolicyConfig(max_autonomous_risk=Risk.NONE)))
        cls.env.sim.inject("crash", "cache", 2)
        cls.env.run(4)                                              # approvals are waiting
        cls.srv = serve(cls.env.aips, "127.0.0.1", 0, OP, humans=cls.humans)
        cls.port = cls.srv.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.env.cleanup()

    def raw(self, method, path, body=b"", headers=None, token=OP, timeout=5):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=timeout)
        h = {"Authorization": f"Bearer {token}"} if token else {}
        h.update(headers or {})
        c.putrequest(method, path)
        for k, v in h.items():
            c.putheader(k, v)
        if "Content-Length" not in h and method == "POST":
            c.putheader("Content-Length", str(len(body)))
        c.endheaders()
        if body:
            c.send(body)
        r = c.getresponse()
        data = r.read()
        c.close()
        try:
            return r.status, json.loads(data or b"{}")
        except ValueError:
            return r.status, data.decode(errors="replace")

    def post(self, path, obj, token=OP):
        return self.raw("POST", path, json.dumps(obj).encode(), token=token)

    def pending(self):
        return self.raw("GET", "/approvals")[1]


class SharedTokenTests(_Server):
    def test_status_admits_identity_is_self_asserted(self):
        self.assertIn("self-asserted", self.raw("GET", "/status")[1]["approver_identity"])

    def test_malformed_requests_get_4xx_never_500_or_hang(self):
        cases = [
            ("bad length", b"", {"Content-Length": "abc"}),
            ("negative length", b"", {"Content-Length": "-1"}),
            ("array body", b"[1,2]", {}),
            ("deep nesting", b"[" * 100_000 + b"]" * 100_000, {}),
            ("not json", b"\xff\xfe\x00garbage", {}),
            ("duplicate keys", b'{"engaged": true, "engaged": false, "by": "x"}', {}),
            ("NaN", b'{"engaged": NaN, "by": "x"}', {}),
        ]
        for name, body, headers in cases:
            with self.subTest(name):
                t0 = time.monotonic()
                st, _ = self.raw("POST", "/killswitch", body, headers)
                self.assertTrue(400 <= st < 500, (name, st))
                self.assertLess(time.monotonic() - t0, 4, name)
        self.assertFalse(self.env.aips.policy.kill_switch)

    def test_wrong_types_in_fields(self):
        ap = self.pending()[0]["id"]
        for bad in (None, [], {}, 12, "", "   ", "\x00"):
            with self.subTest(repr(bad)):
                st, _ = self.post(f"/approvals/{ap}/approve", {"approver": bad})
                self.assertEqual(st, 400, bad)

    def test_no_token_wrong_token_and_health(self):
        self.assertEqual(self.raw("GET", "/status", token=None)[0], 401)
        self.assertEqual(self.raw("GET", "/status", token="x" * 32)[0], 401)
        self.assertEqual(self.raw("GET", "/status", token=OP + "x")[0], 401)
        self.assertEqual(self.raw("GET", "/health", token=None)[0], 200)
        self.assertEqual(self.raw("GET", "/../status")[0], 404)

    def test_flood_stays_up_and_fast(self):
        times, codes = [], []
        lock = threading.Lock()

        def hit():
            t0 = time.perf_counter()
            st, _ = self.raw("GET", "/status", timeout=30)
            with lock:
                times.append(time.perf_counter() - t0)
                codes.append(st)
        ts = [threading.Thread(target=hit) for _ in range(200)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        self.assertEqual(codes.count(200), 200)
        p95 = statistics.quantiles(times, n=100)[94]
        self.assertLess(p95, 10, p95)


class PerPersonTokenTests(_Server):
    humans = {"alice": ALICE, "bob": BOB}

    def test_operator_token_cannot_make_human_decisions(self):
        ap = self.pending()[0]["id"]
        self.assertEqual(self.post(f"/approvals/{ap}/approve", {"approver": "alice"})[0], 403)
        self.assertEqual(self.post("/killswitch", {"engaged": True, "by": "alice"})[0], 403)
        self.assertEqual(self.raw("GET", "/status")[0], 200)                 # reading is still fine

    def test_cannot_approve_in_someone_elses_name(self):
        ap = self.pending()[0]["id"]
        self.assertEqual(self.post(f"/approvals/{ap}/approve", {"approver": "bob"}, token=ALICE)[0], 403)

    def test_two_person_rule_needs_two_tokens(self):
        from aips.core.models import ActionRequest, Level
        a = self.env.aips.approvals.submit(ActionRequest("host.isolate", "db", {}, Level.L3_DECISION, "INC-T"),
                                           "test", approvals_required=2)
        self.assertEqual(self.post(f"/approvals/{a.id}/approve", {}, token=ALICE)[0], 200)
        self.assertEqual(self.post(f"/approvals/{a.id}/approve", {"approver": "Alice"}, token=ALICE)[0], 400)
        self.assertEqual(a.status.value, "pending")
        st, res = self.post(f"/approvals/{a.id}/approve", {}, token=BOB)
        self.assertEqual((st, res["status"]), (200, "approved"))
        self.assertEqual(sorted(a.approvers), ["alice", "bob"])
        self.assertEqual(self.post(f"/approvals/{a.id}/approve", {}, token=BOB)[0], 400)   # replay refused

    def test_status_reports_real_identity(self):
        self.assertEqual(self.raw("GET", "/status")[1]["approver_identity"], "per-person tokens")

    def test_bad_token_setups_are_refused(self):
        for humans in ({"alice": "short"}, {"alice": OP}, {"alice": ALICE, "bob": ALICE}):
            with self.assertRaises(ValueError, msg=str(humans)):
                serve(self.env.aips, "127.0.0.1", 0, OP, humans=humans)


if __name__ == "__main__":
    unittest.main()
