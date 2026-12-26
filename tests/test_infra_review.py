"""Regression tests for the 1.9.0 review of everything around the agent guard: the control loop, the HTTP API, the
audit log, the sandbox, telemetry, backups, public intelligence, Google Cloud and the AIPS web."""

from __future__ import annotations

import http.client
import io
import json
import logging
import os
import shutil
import subprocess
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from aips import cli
from aips.agents.sandbox import LocalSandbox, SandboxLimits
from aips.api.server import serve
from aips.backup.manager import BackupManager, BackupPolicy
from aips.backup.store import IntegrityError, ObjectStore
from aips.backup.vault import RetentionLocked, Vault, VaultConfig
from aips.config import decode_key
from aips.core.audit import AuditLedger
from aips.core.clock import ManualClock
from aips.core.models import ActionRequest, ActionResult, Category, Evidence, Finding, Level, Severity
from aips.experience.store import Episode, ExperienceStore
from aips.identity.guard import IdentityGuard
from aips.integrations.gcp import GcpAdapter, GcpClient, GcpDiscovery, GcpError
from aips.integrations.gcp.auth import AuthError, TokenProvider
from aips.integrations.gcp.discovery import _covers, expand_ports, exposed_ports
from aips.integrations.gcp.emulator import FakeGcp
from aips.intel.collectors import FeedCollector, parse_feed
from aips.intel.models import Advisory, AffectedProduct
from aips.intel.relevance import RelevanceEngine
from aips.intel.versions import AffectedRange, Version
from aips.monitoring.detectors import (DetectionContext, ExternalAlertDetector, MetricHistory, ThresholdRule,
                                       _masked)
from aips.orchestrator import AIPS
from aips.repair.baseline import DesiredStateStore
from aips.repair.executor import CommandAdapter, CommandTemplate, Notifier, RecordingAdapter
from aips.telemetry.inventory import Asset, Inventory, SoftwareComponent
from aips.telemetry.sources import HostTelemetrySource, JsonlTelemetrySource, Observation
from aips.web.cli import plain
from aips.web.hub import WebHub, make_server
from aips.web.human import ApprovalError, HumanLock
from aips.web.node import WebClient, WebNode, _clamp
from aips.web.storage import ProtectedStore, RetentionLocked as StoreLocked
from aips.web.trust import TrustDomain, TrustError

T0 = 1_750_000_000.0
PASS = "correct horse battery"


class Tmp(unittest.TestCase):
    def setUp(self) -> None:
        self.dir = Path(tempfile.mkdtemp(prefix="aips-infra-"))
        self.addCleanup(shutil.rmtree, self.dir, True)


def system(adapter=None, **kw) -> tuple[AIPS, ManualClock]:
    clock = ManualClock(T0)
    inv = Inventory([Asset("db", "database", 3), Asset("api", "service", 3)])
    return AIPS(inv, adapter or RecordingAdapter(), [], clock=clock, **kw), clock


def finding(asset="db", signal="malware", sev=Severity.CRITICAL) -> Finding:
    return Finding(detector="edr", category=Category.SECURITY, severity=sev, confidence=0.95, asset_id=asset,
                   title=f"{signal} on {asset}", created_at=T0, signal=signal, evidence=[Evidence("x", "edr", {}, T0)])


# =========================================================================================== control loop
class ControlLoopTests(unittest.TestCase):
    def test_containment_is_claimed_only_when_isolation_worked(self):
        class Broken(RecordingAdapter):
            def execute(self, req):
                return ActionResult(req.id, req.kind, req.target, False, "no permission")

        for adapter, contained in ((Broken(), False), (RecordingAdapter(), True)):
            aips, _ = system(adapter)
            inc = aips.engine.submit(Level.L3_DECISION, [finding(signal="unknown")], "test")
            aips.engine._execute(inc, ActionRequest("host.isolate", "db", {}, Level.L3_DECISION, inc.id), 1)
            self.assertEqual("db" in aips.engine.conflicts.containment, contained)

    def test_closing_one_incident_keeps_the_containment_of_another(self):
        aips, _ = system()
        a = aips.engine.submit(Level.L3_DECISION, [finding(signal="one")], "test")
        b = aips.engine.submit(Level.L3_DECISION, [finding(signal="two", asset="api")], "test")
        aips.engine.conflicts.contained("api", a.id)
        aips.engine.close_human_incident(b.id, "sam", "done")
        self.assertEqual(aips.engine.conflicts.containment, {"api": a.id})
        aips.engine.close_human_incident(a.id, "sam", "done")
        self.assertEqual(aips.engine.conflicts.containment, {})

    def test_closing_an_incident_withdraws_its_approvals(self):
        aips, _ = system()
        inc = aips.engine.submit(Level.L3_DECISION, [finding(signal="one")], "test")
        ap = aips.approvals.submit(ActionRequest("host.isolate", "db", {}, Level.L3_DECISION, inc.id), "risky")
        aips.engine.close_human_incident(inc.id, "sam", "done")
        with self.assertRaises(ValueError):
            aips.approve(ap.id, "sam")

    def test_an_approval_without_an_incident_is_carried_out(self):
        adapter = RecordingAdapter()
        aips, _ = system(adapter)
        ap = aips.approvals.submit(ActionRequest("service.restart", "api", {}, Level.L3_DECISION), "late", 2)
        self.assertNotIn("executed", aips.approve(ap.id, "Sam "))
        self.assertEqual(adapter.calls, [])
        self.assertTrue(aips.approve(ap.id, "kim")["executed"])
        self.assertEqual([c.kind for c in adapter.calls], ["service.restart"])
        self.assertEqual(aips.audit.records("approval.approve")[0].actor, "sam")

    def test_a_rejecter_is_not_listed_as_approver(self):
        aips, _ = system()
        ap = aips.approvals.submit(ActionRequest("service.restart", "api", {}, Level.L3_DECISION), "x")
        self.assertEqual(aips.reject(ap.id, "Sam")["rejected_by"], "sam")
        self.assertEqual(ap.approvers, [])

    def test_a_failed_escalation_is_reported_not_lost(self):
        aips, _ = system()
        aips.engine.submit = lambda *a, **k: 1 / 0
        aips.ingest_findings([finding()])
        aips.tick()
        self.assertEqual(aips.counters["escalation_errors"], 1)
        self.assertTrue(aips.audit.records("escalation.failed"))
        self.assertTrue(any("could not open an incident" in m["subject"] for m in aips.notifier.outbox))

    def test_an_appeal_cannot_be_reviewed_by_its_submitter_in_disguise(self):
        g = IdentityGuard()
        g.freeze("bob", "test", T0)
        a = g.submit_appeal("bob", "Alice", "please", T0)
        with self.assertRaises(ValueError):
            g.review_appeal(a.id, " alice ", True, T0)

    def test_a_crashing_cycle_does_not_stop_aips_run(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
            (Path(d) / "inv.toml").write_text('[[assets]]\nid = "db"\nkind = "database"\ncriticality = 3\n')
            cfg = Path(d) / "aips.toml"
            cfg.write_text('[aips]\ndata_dir = "data"\n[inventory]\npath = "inv.toml"\n')
            calls = []
            real = AIPS.tick

            def tick(self):
                calls.append(1)
                if len(calls) == 1:
                    self.ticks += 1
                    raise RuntimeError("boom")
                return real(self)
            AIPS.tick = tick
            try:
                with redirect_stderr(io.StringIO()):
                    code = cli.main(["run", "--config", str(cfg), "--ticks", "2", "--tick-seconds", "0.01", "--no-api"])
            finally:
                AIPS.tick = real
            self.assertEqual((code, len(calls)), (0, 2))


class ExperienceTests(unittest.TestCase):
    @staticmethod
    def episode(run, inc="INC-000001", outcome="resolved"):
        return Episode(f"{run}:{inc}", inc, "api", "capacity", "overload", "scale", T0, outcome, 1.0, T0 + 60, run_id=run)

    def test_incidents_of_different_runs_are_different_incidents(self):
        st = ExperienceStore()
        for run in ("r1", "r2", "r3"):
            st.record_episode(self.episode(run))
        self.assertEqual(st.recurrence("api", "overload", 0), 3)
        self.assertEqual(st.summary()["incidents"], 3)

    def test_a_strategy_that_did_nothing_gets_no_credit(self):
        st = ExperienceStore()
        st.record_episode(self.episode("r1", outcome="superseded"))
        self.assertEqual(st.strategy_stats("overload"), {})
        self.assertEqual(st.recurrence("api", "overload", 0), 1)


# =========================================================================================== HTTP API
class ApiTests(unittest.TestCase):
    TOKEN = "t" * 32

    def setUp(self) -> None:
        self.aips, _ = system()
        self.srv = serve(self.aips, "127.0.0.1", 0, self.TOKEN)
        self.addCleanup(self.srv.server_close)
        self.addCleanup(self.srv.shutdown)

    def raw(self, method, path, body=b"", length=None):
        c = http.client.HTTPConnection("127.0.0.1", self.srv.server_address[1], timeout=10)
        try:
            c.putrequest(method, path)
            c.putheader("Authorization", f"Bearer {self.TOKEN}")
            c.putheader("Content-Length", str(len(body)) if length is None else length)
            c.endheaders()
            if body:
                c.send(body)
            r = c.getresponse()
            return r.status, json.loads(r.read())
        finally:
            c.close()

    def test_bad_requests_get_an_answer(self):
        deep = b'{"args":' + b"[" * 200_000 + b"]" * 200_000 + b"}"
        for body, length in ((b"", "-5"), (b"", "abc"), (b"[1]", None), (b"{", None), (deep, None),
                             (b'{"approver": 5}', None)):
            status, _ = self.raw("POST", "/approvals/x/approve", body, length)
            self.assertEqual(status, 400, (body[:20], length))

    def test_ambiguous_values_are_refused(self):
        for path, body in (("/appeals/A/review", b'{"reviewer":"x","grant":"false"}'),
                           ("/killswitch", b'{"by":"x","engaged":"false"}'),
                           ("/killswitch", b'{"by":"x","engaged":true,"engaged":false}'),
                           ("/findings", b'{"asset":"db","title":"t","confidence":NaN}'),
                           ("/findings", b'{"asset":"db","title":"t","confidence":7}'),
                           ("/findings", b'{"asset":["db"],"title":"t"}')):
            self.assertEqual(self.raw("POST", path, body)[0], 400, body)
        self.assertFalse(self.aips.policy.kill_switch)

    def test_limits_are_clamped_and_errors_do_not_leak(self):
        self.assertEqual(len(self.raw("GET", "/audit?limit=0")[1]), 1)
        self.assertEqual(self.raw("GET", "/audit?limit=-1")[0], 400)
        self.aips.status = lambda: 1 / 0
        off = logging.root.manager.disable            # other test files switch logging off for the whole run
        logging.disable(logging.NOTSET)
        self.addCleanup(logging.disable, off)
        with self.assertLogs("aips.api", "ERROR"):
            self.assertEqual(self.raw("GET", "/status"), (500, {"error": "internal error"}))


# =========================================================================================== audit log
class AuditTests(Tmp):
    def ledger(self, n=5, key=b"k"):
        p = self.dir / "a.jsonl"
        led = AuditLedger(p, key=key)
        for i in range(n):
            led.append("x", "e", {"i": i})
        return p, led

    def test_cutting_records_off_the_end_is_noticed(self):
        p, _ = self.ledger()
        self.assertTrue(AuditLedger.verify_file(p, b"k")[0])
        lines = p.read_bytes().splitlines(keepends=True)
        p.write_bytes(b"".join(lines[:-2]))
        self.assertFalse(AuditLedger.verify_file(p, b"k")[0])

    def test_two_processes_can_write_one_log(self):
        p, a = self.ledger(1)
        b = AuditLedger(p, key=b"k")
        for i in range(5):
            a.append("a", "e", i)
            b.append("b", "e", i)
        ok, _, why = AuditLedger.verify_file(p, b"k")
        self.assertTrue(ok, why)
        self.assertEqual(len(AuditLedger(p, key=b"k")), 11)

    def test_a_new_log_is_really_written_to_disk(self):
        """An empty ledger counted as "no ledger", so `aips run` kept its whole audit log in memory only."""
        p = self.dir / "new.jsonl"
        AIPS(Inventory([]), RecordingAdapter(), [], audit=AuditLedger(p, key=b"k"))
        self.assertIn("aips.started", p.read_text())

    def test_a_missing_log_is_not_a_good_log(self):
        self.assertFalse(AuditLedger.verify_file(self.dir / "gone.jsonl")[0])

    def test_verifying_changes_nothing(self):
        p, _ = self.ledger()
        p.write_bytes(p.read_bytes() + b'{"torn')
        before = p.read_bytes()
        AuditLedger.verify_file(p, b"k")
        self.assertEqual(p.read_bytes(), before)

    def test_cli_reads_a_hex_key_like_the_config_does(self):
        key = "ab" * 32
        p, _ = self.ledger(key=decode_key(key))
        os.environ["AIPS_TEST_KEY"] = key
        self.addCleanup(os.environ.pop, "AIPS_TEST_KEY", None)
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            self.assertEqual(cli.main(["audit", "verify", str(p), "--key-env", "AIPS_TEST_KEY"]), 0)
            self.assertEqual(cli.main(["audit", "verify", str(p), "--key-env", "AIPS_NOT_SET"]), 2)


# =========================================================================================== sandbox
class SandboxTests(Tmp):
    def test_a_job_id_cannot_leave_the_sandbox_folder(self):
        sb = LocalSandbox(self.dir / "jails")
        for bad in ("../out", "..", ".", str(self.dir / "elsewhere")):
            with self.assertRaises(ValueError):
                sb.prepare(job_id=bad)

    def test_a_link_out_of_the_workspace_is_not_copied(self):
        secret = self.dir / "secret.txt"
        secret.write_text("s3cret")
        ws = self.dir / "ws"
        ws.mkdir()
        (ws / "ok.txt").write_text("fine")
        try:
            os.symlink(secret, ws / "link.txt")
        except OSError:
            self.skipTest("no permission to make links here")
        _, jail = LocalSandbox(self.dir / "jails").prepare(ws)
        names = {p.name for p in jail.rglob("*")}
        self.assertIn("ok.txt", names)
        self.assertNotIn("link.txt", names)


# =========================================================================================== telemetry / executor
class TelemetryTests(Tmp):
    def test_jsonl_bad_lines_partial_lines_and_rotation(self):
        p = self.dir / "t.jsonl"
        src = JsonlTelemetrySource(p)
        good = '{"type":"metric","asset":"a","metric":"m","value":%d}\n'
        p.write_text("[1,2]\n" + '{"type":"metric"}\n' + "nonsense\n" + good % 1 + '{"type":"metric","ass')
        self.assertEqual([m.value for m in src.collect(T0).metrics], [1.0])
        self.assertEqual(src.skipped, 3)
        with p.open("a") as fh:
            fh.write('et":"a","metric":"m","value":2}\n')
        self.assertEqual([m.value for m in src.collect(T0).metrics], [2.0])
        p.write_text(good % 3)                                          # rotated: shorter than before
        self.assertEqual([m.value for m in src.collect(T0).metrics], [3.0])
        self.assertEqual(src.collect(T0).metrics, [])

    def test_http_probe_can_expect_an_error_status(self):
        srv = serve(system()[0], "127.0.0.1", 0, "t" * 32)
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        url = f"http://127.0.0.1:{srv.server_address[1]}/status"
        src = HostTelemetrySource("h", probes={"up": {"type": "http", "url": url, "expect": 401},
                                               "down": {"type": "http", "url": url}, "broken": {"url": url}})
        self.assertEqual(src.collect(T0).service_up, {"up": True, "down": False, "broken": False})

    def test_one_bad_alert_does_not_hide_the_others(self):
        ctx = DetectionContext(Inventory(), DesiredStateStore(), MetricHistory(), T0)
        alerts = [{"type": "alert"}, {"type": "alert", "asset": "a", "severity": "??"},
                  {"type": "alert", "asset": "a", "confidence": "nan"}, {"type": "alert", "asset": "a", "title": "real"}]
        out = ExternalAlertDetector().detect(Observation(ts=T0, events=alerts), ctx)
        self.assertEqual([f.title for f in out], ["real"])

    def test_secrets_are_masked_in_drift_evidence(self):
        self.assertNotIn("hunter2", str(_masked("db.password", "hunter2")))
        self.assertNotIn("hunter2", str(_masked("db", {"api_key": "hunter2"})))
        self.assertNotEqual(_masked("password", "a"), _masked("password", "b"))
        self.assertEqual(_masked("db.port", 5432), 5432)

    def test_unknown_threshold_operator_is_refused_at_start(self):
        with self.assertRaises(ValueError):
            ThresholdRule.from_dict({"metric": "cpu", "op": "=>", "value": 1})


class ExecutorTests(unittest.TestCase):
    def test_option_injection_and_trailing_newlines_are_refused(self):
        for bad in ("--force", "web\n"):
            with self.assertRaises(ValueError):
                CommandAdapter.render(["restart", "{target}"], {"target": bad})
        self.assertEqual(CommandAdapter.render(["--n={n}"], {"n": "-1"}), ["--n=-1"])

    def test_an_impossible_rollback_is_found_before_acting(self):
        ran = []

        def runner(argv, **kw):
            ran.append(argv)
            return subprocess.CompletedProcess(argv, 0, "", "")
        a = CommandAdapter({"x": CommandTemplate(["do", "{target}"], ["undo", "{missing}"])}, runner)
        self.assertFalse(a.execute(ActionRequest("x", "web")).success)
        self.assertEqual(ran, [])

    def test_notifier_survives_a_broken_webhook_address(self):
        n = Notifier(["https://exa mple:bad"])
        self.assertFalse(n.send("s", "b", data={"x": object()}))


# =========================================================================================== backups
class BackupTests(Tmp):
    def setUp(self) -> None:
        super().setUp()
        self.main = self.dir / "main"
        self.main.mkdir()
        for i in range(6):
            (self.main / f"f{i}.txt").write_text(f"text {i}")
        self.vault = Vault(VaultConfig(str(self.dir / "vault"), ["10.0.0.0/8"], 1000), b"k")
        self.mgr = self.manager()

    def manager(self, **kw) -> BackupManager:
        return BackupManager(self.main, ObjectStore(self.dir / "copy"), b"k", self.vault, replication_ip="10.0.0.1", **kw)

    def test_clean_restore_keeps_excluded_files(self):
        mgr = self.manager(exclude=("logs", "*.tmp"))
        (self.main / "logs").mkdir()
        (self.main / "logs" / "a.log").write_text("x")
        (self.main / "logs-2026.txt").write_text("not excluded")
        m = mgr.snapshot(T0)
        self.assertIn("logs-2026.txt", m.files)
        self.assertNotIn("logs/a.log", m.files)
        (self.main / "f0.txt").write_text("broken")
        (self.main / "new.locked").write_text("ransom")
        rep = mgr.restore(m.id, clean_target=True)
        self.assertTrue(rep.verified, rep.errors)
        self.assertTrue((self.main / "logs" / "a.log").exists())
        self.assertFalse((self.main / "new.locked").exists())
        self.assertEqual((self.main / "f0.txt").read_text(), "text 0")

    def test_a_failed_restore_deletes_nothing(self):
        m = self.mgr.snapshot(T0)
        self.mgr.copy.delete_object(m.files["f1.txt"].sha256)
        (self.main / "precious.txt").write_text("only copy")
        rep = self.mgr.restore(m.id, clean_target=True)
        self.assertFalse(rep.verified)
        self.assertTrue((self.main / "precious.txt").exists())

    def test_an_unreadable_file_does_not_stop_the_snapshot(self):
        self.mgr.snapshot(T0)
        (self.main / "f1.txt").write_text("changed text")
        (self.main / "f2.txt").write_text("other change")
        real = Path.read_bytes

        def read_bytes(p):
            if p.name == "f1.txt":
                raise PermissionError("locked")
            return real(p)
        Path.read_bytes = read_bytes
        try:
            m = self.mgr.snapshot(T0 + 1)
        finally:
            Path.read_bytes = real
        self.assertEqual(self.mgr.copy.get(m.files["f1.txt"].sha256), b"text 1")
        self.assertEqual(self.mgr.copy.get(m.files["f2.txt"].sha256), b"other change")
        self.assertIn("f1.txt", " ".join(m.notes))

    def test_a_damaged_manifest_never_leads_to_deleted_data(self):
        a = self.mgr.snapshot(T0)
        only_a = a.files["f0.txt"].sha256
        (self.main / "f0.txt").write_text("v2, longer")
        b = self.mgr.snapshot(T0 + 1)
        path = self.dir / "copy" / "manifests" / f"{a.id}.json"
        good = path.read_text()
        path.write_text("{")
        self.assertEqual(self.mgr.latest().id, b.id)
        self.mgr.prune()
        self.assertTrue(self.mgr.copy.has(only_a))
        self.assertIn(a.id, self.mgr.verify()["copy_manifests_bad"])
        path.write_text(good)
        self.assertEqual(self.mgr.verify()["copy_manifests_bad"], [])

    def test_one_damaged_snapshot_does_not_hold_back_the_rest(self):
        a = self.mgr.snapshot(T0)
        self.mgr.copy.delete_object(a.files["f0.txt"].sha256)
        (self.main / "f0.txt").write_text("v2, longer")
        self.mgr.snapshot(T0 + 1)
        out = self.mgr.replicate(T0 + 2)
        self.assertEqual((out["replicated"], list(out["failed"])), (1, [a.id]))

    def test_losing_the_lock_file_does_not_unlock_the_vault(self):
        m = self.mgr.snapshot(T0)
        self.mgr.replicate(T0)
        for content in (None, "{broken", "[]"):
            locks = self.dir / "vault" / "locks.json"
            if content is None:
                locks.unlink()
            else:
                locks.write_text(content)
            v = Vault(self.vault.config, b"k")
            with self.assertRaises(RetentionLocked):
                v.delete_snapshot(m.id, "10.0.0.1", T0 + 10)

    def test_hold_survives_a_restart_and_accepting_a_change_ends_it(self):
        self.mgr.snapshot(T0)
        for i in range(6):
            (self.main / f"f{i}.txt").rename(self.main / f"f{i}.locked")
            (self.main / f"f{i}.locked").write_bytes(os.urandom(4096))
        self.assertTrue(self.mgr.snapshot(T0 + 1).suspect)
        again = self.manager()
        self.assertTrue(again.replication_held)
        self.assertIn("mass-change", again.hold_reason)
        self.assertEqual(len(again.resume_replication(accept_changes=True)), 1)
        self.assertFalse(self.mgr.replication_held)
        self.assertFalse(again.snapshot(T0 + 2).suspect)

    def test_drills_are_scheduled(self):
        mgr = self.manager(policy=BackupPolicy(drill_interval_s=100))
        mgr.snapshot(T0)
        self.assertFalse(mgr.drill_due(T0))
        self.assertTrue(mgr.drill_due(T0 + 100))
        self.assertTrue(mgr.restore_drill(T0 + 100)["ok"])
        self.assertFalse(mgr.drill_due(T0 + 150))

    def test_unknown_snapshot_is_a_clear_error(self):
        with self.assertRaises(IntegrityError):
            self.mgr.restore("nope")


# =========================================================================================== intelligence
class IntelTests(unittest.TestCase):
    def assess(self, version, ranges, engine=None):
        inv = Inventory([Asset("h", "host", 3, software=[SoftwareComponent("nginx", version)])])
        adv = Advisory("CVE-1", "nvd", "t", products=[AffectedProduct("nginx", ranges=ranges)])
        eng = engine or RelevanceEngine(inv)
        eng.inventory = inv
        return eng.assess_advisories([adv], T0), eng

    def test_the_fix_for_the_installed_branch_is_named(self):
        ranges = [AffectedRange("1.0", None, None, "1.4.9"), AffectedRange("2.0", None, None, "2.2.1")]
        rep, _ = self.assess("2.1", ranges)
        self.assertEqual(rep.findings[0].tags["fixed_version"], "2.2.1")

    def test_an_unknown_version_is_possible_not_confirmed_or_cleared(self):
        rep, _ = self.assess("latest", [AffectedRange(None, None, None, "1.4.9")])
        self.assertEqual([m.status for m in rep.matches], ["possible"])

    def test_a_downgrade_is_reported_again(self):
        ranges = [AffectedRange(None, None, None, "1.4.9")]
        rep, eng = self.assess("1.4.0", ranges)
        self.assertEqual(len(rep.findings), 1)
        self.assertEqual(len(self.assess("1.4.0", ranges, eng)[0].findings), 0)
        self.assertEqual(len(self.assess("1.3.0", ranges, eng)[0].findings), 1)

    def test_letters_and_pre_releases(self):
        for older, newer in (("1.1.1", "1.1.1a"), ("1.1.1a", "1.1.1k"), ("1.1.1c", "1.1.1d"), ("1.0a1", "1.0"),
                             ("1.0b2", "1.0rc1"), ("2.0-SNAPSHOT", "2.0"), ("1.0.2z", "1.0.2zg")):
            self.assertLess(Version(older), Version(newer), (older, newer))

    def test_feeds(self):
        evil = '<?xml version="1.0" encoding="utf-16"?><!DOCTYPE x [<!ENTITY a "b">]><rss/>'.encode("utf-16")
        with self.assertRaises(ValueError):
            parse_feed(evil)

        class Fetcher:
            def fetch(self, url):
                if "bad" in url:
                    raise OSError("down")
                return b"<rss" if "broken" in url else b"<rss><item><title>t</title></item></rss>"
        c = FeedCollector(Fetcher(), ["bad", "broken", "ok"])
        self.assertEqual([r.title for r in c.fetch()], ["t"])
        self.assertEqual(set(c.errors), {"bad", "broken"})


# =========================================================================================== Google Cloud
class GcpTests(unittest.TestCase):
    def setUp(self) -> None:
        self.g = FakeGcp("demo-project")
        for n in ("web-1", "web-2"):
            self.g.add_instance(n, ["web"])
        self.g.add_instance("plain")
        self.g.add_firewall("open", ["80", "4444"])
        self.c = GcpClient("demo-project", transport=self.g, sleep=lambda s: None)
        self.a = GcpAdapter(self.c)

    def exposed(self, name):
        t = GcpDiscovery(self.c).topology()
        return exposed_ports(t.instances[name], t.firewalls)

    def test_blocking_a_port_touches_only_that_vm(self):
        for vm, other in (("web-1", "web-2"), ("plain", "web-1")):
            r = self.a.execute(ActionRequest("network.block_port", vm, {"port": 4444}))
            self.assertTrue(r.success, r.detail)
            self.assertEqual(self.exposed(vm), [80])
            self.assertEqual(self.exposed(other), [80, 4444])
            again = self.a.execute(ActionRequest("network.block_port", vm, {"port": 4444}))
            self.assertTrue(again.success, again.detail)                       # already done is done
            self.assertTrue(self.a.rollback(r).success)
            self.assertTrue(self.a.rollback(again).success)
            self.assertEqual(self.exposed(vm), [80, 4444])

    def test_long_names_do_not_collide(self):
        names = ["a" * 60 + "1", "a" * 60 + "2"]
        rules = set()
        for n in names:
            self.g.add_instance(n)
        for n in names:
            rules.add(self.a.execute(ActionRequest("network.block_port", n, {"port": 22})).rollback["firewall"])
        self.assertEqual(len(rules), 2)
        self.assertTrue(all(len(r) <= 63 for r in rules))

    def test_someone_elses_rule_with_our_name_is_not_accepted(self):
        self.g.add_firewall("aips-block-4444-plain", ["4444"])
        self.assertFalse(self.a.execute(ActionRequest("network.block_port", "plain", {"port": 4444})).success)

    def test_expired_token_is_renewed_once_and_network_errors_are_retried(self):
        class Tokens(TokenProvider):
            n = 0

            def _fetch(self):
                self.n += 1
                return f"t{self.n}", 3000
        tokens, seen = Tokens(), []

        def transport(method, url, headers, body):
            seen.append(headers["Authorization"])
            if len(seen) == 1:
                raise urllib.error.URLError("reset")
            return (401, {}) if headers["Authorization"] == "Bearer t1" else (200, {"ok": 1})
        self.assertEqual(GcpClient("p", tokens, transport, sleep=lambda s: None).get("https://x/"), {"ok": 1})
        self.assertEqual(seen, ["Bearer t1", "Bearer t1", "Bearer t2"])
        with self.assertRaises(GcpError):
            GcpClient("p", tokens, lambda *a: (401, {}), sleep=lambda s: None).get("https://x/")

    def test_missing_credentials_are_an_answer_not_a_crash(self):
        class NoTokens(TokenProvider):
            def _fetch(self):
                raise AuthError("none")
        a = GcpAdapter(GcpClient("p", NoTokens(), self.g, sleep=lambda s: None))
        self.assertIsNone(a.health("web-1"))
        self.assertFalse(a.freeze_identity("x@y.iam.gserviceaccount.com", True)[0])

    def test_odd_ports_and_names_do_not_break_discovery(self):
        self.assertEqual(expand_ports(["80", "x", "90-", "100-101"]), [80, 100, 101])
        self.assertFalse(_covers([{"IPProtocol": "tcp", "ports": ["x-y"]}], 80))
        import tomllib
        inv = Inventory([Asset('we"ird\\name\n', "host", 3)])
        self.assertEqual(tomllib.loads(GcpDiscovery.to_toml(inv))["assets"][0]["id"], 'we"ird\\name\n')


# =========================================================================================== AIPS web
class TrustTests(Tmp):
    def test_a_running_hub_sees_a_revocation_and_never_undoes_it(self):
        path = self.dir / "domain.json"
        hub_side = TrustDomain.create("d", path)
        cred = hub_side.issue("n", ["client"])
        TrustDomain.load(path).revoke("n")                              # `aips web revoke` in another process
        with self.assertRaises(TrustError):
            hub_side.verify("POST", "/x", b"", cred.sign("POST", "/x", b""))
        hub_side.issue("other", ["client"])
        self.assertTrue(TrustDomain.load(path).members["n"].revoked)

    def test_nan_time_and_odd_signatures_are_refused(self):
        d = TrustDomain.create("d")
        cred = d.issue("n", ["client"])
        with self.assertRaises(TrustError) as e:
            d.verify("POST", "/x", b"", cred.sign("POST", "/x", b"", now=float("nan")))
        self.assertEqual(e.exception.code, "clock_skew")
        h = cred.sign("POST", "/x", b"") | {"X-AIPS-Sig": "\u00e9" * 64}
        with self.assertRaises(TrustError):
            d.verify("POST", "/x", b"", h)

    def test_a_reset_passphrase_ends_the_old_one_on_a_running_hub(self):
        path = self.dir / "human.json"
        code = HumanLock(path).setup(PASS)
        hub = HumanLock(path)
        hub.unlock(PASS)
        old = hub.approve(PASS, "r1", "act")
        HumanLock(path).reset_with_recovery(code, "another long phrase")
        with self.assertRaises(ApprovalError):
            hub.verify(old, "r1", "act")

    @unittest.skipIf(os.name == "nt", "POSIX file modes")
    def test_secret_files_are_private(self):
        d = TrustDomain.create("d", self.dir / "domain.json")
        d.issue("n", ["client"]).save(self.dir / "n.json")
        HumanLock(self.dir / "human.json").setup(PASS)
        for n in ("domain.json", "n.json", "human.json"):
            self.assertEqual((self.dir / n).stat().st_mode & 0o777, 0o600, n)

    def test_what_a_human_approves_is_shown_as_it_is(self):
        self.assertEqual(plain("rm x\x1b[2K\r\u202eok"), "rm x\\u001b[2K\\u000d\\u202eok")
        self.assertEqual(plain("caf\u00e9 ok"), "caf\u00e9 ok")


class HubTests(Tmp):
    def setUp(self) -> None:
        super().setUp()
        self.t = [1_000_000.0]
        self.dom = TrustDomain.create("d")
        self.hub = self.new_hub()

    def new_hub(self) -> WebHub:
        return WebHub(self.dom, self.dir, lease_s=30, offline_s=20, clock=lambda: self.t[0])

    def join(self, name, *roles):
        self.dom.issue(name, list(roles))
        self.hub.heartbeat(name, list(roles), {}, "x")

    def test_the_only_sandbox_node_gets_its_job_back(self):
        self.join("a", "sandbox")
        job = self.hub.submit("sandbox", "sandbox", {"command": "x"})
        self.hub.poll("a")
        self.t[0] += 31
        self.hub.tick()
        self.assertEqual(self.hub.nodes["a"].running, 0)
        self.hub.heartbeat("a", ["sandbox"], {}, "x")
        self.assertEqual(self.hub.poll("a")["id"], job.id)

    def test_a_busy_node_keeps_its_job_and_a_late_answer_is_no_forgery(self):
        self.join("a", "sandbox")
        self.join("b", "sandbox")
        job = self.hub.submit("sandbox", "sandbox", {"command": "x", "limits": {"timeout_s": 60}})
        self.hub.poll("a")
        for _ in range(4):
            self.t[0] += 15
            self.hub.heartbeat("a", ["sandbox"], {}, "x")
            self.assertEqual(self.hub.tick()["requeued"], 0)
        self.t[0] += 200                                                  # over its limit
        self.hub.heartbeat("a", ["sandbox"], {}, "x")
        self.hub.heartbeat("b", ["sandbox"], {}, "x")
        self.assertEqual(self.hub.tick()["requeued"], 1)
        self.assertEqual(self.hub.poll("b")["id"], job.id)
        self.assertFalse(self.hub.complete("a", job.id, {})["ok"])
        self.assertFalse(self.hub.nodes["a"].quarantined)
        self.assertTrue(self.hub.complete("b", job.id, {"exit_code": 0})["ok"])

    def test_a_result_from_before_a_hub_restart_is_ignored(self):
        self.join("a", "sandbox")
        self.assertFalse(self.hub.complete("a", "unknownjob", {})["ok"])
        self.assertTrue(self.dom.roles("a"))

    def test_a_job_nobody_waits_for_is_not_run(self):
        self.join("a", "sandbox")
        job = self.hub.submit("sandbox", "sandbox", {"command": "x", "files": {"a": "b"}})
        with self.assertRaises(TimeoutError):
            self.hub.wait(job, 0.01)
        self.assertIsNone(self.hub.poll("a"))
        self.assertNotIn("files", job.payload)
        self.t[0] += 4000
        self.hub.tick()
        self.assertEqual(self.hub.jobs, {})

    def test_replica_locations_survive_a_restart(self):
        self.join("s", "storage")
        d = self.hub.storage_put("n", b"data", "c")["digest"]
        job = self.hub.poll("s")
        self.hub.complete("s", job["id"], {"stored": True, "digest": d})
        self.assertEqual(self.new_hub().replicas[d], {"s"})

    def test_malformed_bodies_are_answered(self):
        cred = self.dom.issue("n", ["client"])
        for path, body in (("/web/heartbeat", b"[1]"), ("/web/heartbeat", b"{"), ("/web/heartbeat", b'{"metrics":[1]}'),
                           ("/web/heartbeat", b'{"metrics":{"cpu":NaN}}'),
                           ("/web/sandbox/run", b'{"command":"x","timeout":NaN}')):
            status, _, _ = self.hub.handle("POST", path, body, cred.sign("POST", path, body, now=self.t[0]), "x")
            self.assertEqual(status, 400, (path, body))
        self.assertEqual(self.hub.handle("POST", "/web/approve", b"{", {}, "127.0.0.1")[0], 400)

    def test_approvals_behind_a_local_proxy_are_not_local(self):
        self.assertEqual(self.hub.handle("GET", "/web/approvals", b"", {}, "127.0.0.1")[0], 200)
        self.assertEqual(self.hub.handle("GET", "/web/approvals", b"", {"X-Forwarded-For": "1.2.3.4"}, "127.0.0.1")[0],
                         403)

    def test_a_job_cannot_raise_a_nodes_own_limits(self):
        own = SandboxLimits(timeout_s=10, memory_mb=100, network=False)
        got = _clamp(own, {"timeout_s": 999, "memory_mb": 50, "network": True, "low_integrity": False, "x": 1})
        self.assertEqual((got.timeout_s, got.memory_mb, got.network, got.low_integrity), (10, 50, False, True))
        for bad in (float("nan"), -1, "9"):
            with self.assertRaises(ValueError):
                _clamp(own, {"timeout_s": bad})

    def test_a_portal_that_answers_401_does_not_stop_the_node(self):
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

        class Portal(BaseHTTPRequestHandler):
            def do_POST(self):  # noqa: N802
                self.send_response(401)
                self.end_headers()
                self.wfile.write(b"<html>log in to the wifi</html>")

            def log_message(self, *a):
                pass
        srv = ThreadingHTTPServer(("127.0.0.1", 0), Portal)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        url = f"http://127.0.0.1:{srv.server_address[1]}"
        node = WebNode(self.dom.issue("n", ["client"]), self.dir / "n", url)
        t = node.start(0.01)
        time.sleep(0.3)
        self.assertTrue(t.is_alive())
        node.stop()
        t.join(5)

    def test_bad_content_length_is_answered(self):
        srv = make_server(self.hub, port=0)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        c = http.client.HTTPConnection("127.0.0.1", srv.server_address[1], timeout=5)
        c.putrequest("POST", "/web/poll")
        c.putheader("Content-Length", "-1")
        c.endheaders()
        self.assertEqual(c.getresponse().status, 400)
        c.close()
        self.assertRaises(ValueError, WebClient, self.dom.issue("q", ["client"]), "ftp://x")


class ProtectedStoreTests(Tmp):
    def test_damaged_content_is_healed_by_storing_it_again_and_versions_are_unique(self):
        st = ProtectedStore(self.dir, b"k", retention_s=10)
        v = st.put("n", b"data", "x", T0)
        p = st.objects._path(v.digest)
        os.chmod(p, 0o600)
        p.write_bytes(b"garbage")
        st.put("n", b"data", "x", T0)
        self.assertEqual(st.get("n")[1], b"data")
        with self.assertRaises(StoreLocked):
            st.delete("n", "x", T0 + 5)
        st.delete("n", "x", T0 + 11)
        self.assertEqual(st.put("n", b"new", "x", T0 + 12).version, 3)


if __name__ == "__main__":
    unittest.main()
