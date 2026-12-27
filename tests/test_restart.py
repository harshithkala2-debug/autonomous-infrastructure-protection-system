"""Limits closed in 1.10: a hook that can't answer stops the call, restarts forget nothing, and every human who
decides something over the API has their own token."""

from __future__ import annotations

import http.client
import json
import logging
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from aips import easy
from aips.agents import claude_code
from aips.api.server import serve
from aips.core import state as state_mod
from aips.core.audit import AuditLedger
from aips.core.models import (ActionRequest, ActionResult, Category, Finding, Incident, IncidentStatus, Level, Severity,
                              new_id)
from aips.core.policy import Approval, ApprovalStatus, PolicyConfig
from aips.core.state import StateDamaged, StateFile, decode, encode
from aips.decision.playbooks import Check, Playbook, PlaybookLibrary, Step
from aips.identity.guard import AccessEvent, Identity, PermissionBoundary, PermissionRule
from aips.orchestrator import AIPS, AIPSConfig
from aips.repair.executor import RecordingAdapter
from aips.sim.scenarios import SimEnvironment, run_scenario
from aips.telemetry.inventory import Asset, Inventory

KEY = b"k" * 32


class Folder(unittest.TestCase):
    def setUp(self) -> None:
        self.dir = Path(tempfile.mkdtemp(prefix="aips-restart-"))
        self.addCleanup(shutil.rmtree, self.dir, True)


# ------------------------------------------------------------------------------------------------- the hook
class HookTests(Folder):
    def hook(self, code: str) -> subprocess.CompletedProcess:
        env = {**os.environ, "AIPS_AGENT_HOME": str(self.dir)}
        ev = json.dumps({"hook_event_name": "PreToolUse", "session_id": "s", "tool_name": "Bash",
                         "tool_input": {"command": "git status"}, "tool_use_id": "t", "cwd": str(self.dir)})
        return subprocess.run([sys.executable, "-c", code], input=ev, capture_output=True, text=True, env=env, timeout=60)

    def test_a_hook_that_fails_stops_the_call(self):
        hooks = claude_code.hook_settings("python")["hooks"]
        self.assertEqual(hooks["PreToolUse"][0]["hooks"][0]["onFailure"], "block")
        for ev in ("PostToolUse", "PostToolUseFailure"):           # the tool already ran: nothing left to stop
            self.assertNotIn("onFailure", hooks[ev][0]["hooks"][0])
        self.assertLess(claude_code.ANSWER_WITHIN_S, claude_code.HOOK_TIMEOUT_S)

    def test_a_slow_check_becomes_a_question(self):
        slow = ("import time; from aips.agents import claude_code as c; "
                "c.load_guard = lambda *a: time.sleep(30); c.main(deadline_s=1.0)")
        t0 = time.monotonic()
        out = json.loads(self.hook(slow).stdout)["hookSpecificOutput"]
        self.assertLess(time.monotonic() - t0, 20)
        self.assertEqual(out["permissionDecision"], "ask")
        self.assertIn("could not finish", out["permissionDecisionReason"])

    def test_a_normal_check_is_not_disturbed(self):
        r = self.hook("from aips.agents import claude_code as c; raise SystemExit(c.main(deadline_s=20))")
        self.assertEqual((r.returncode, r.stdout), (0, ""), r.stderr)

    def test_status_and_start_repair_an_older_setup(self):
        p = self.dir / "settings.json"
        old = {"type": "command", "command": f'"{sys.executable}" -m aips agent hook', "timeout": 30}
        p.write_text(json.dumps({"hooks": {"PreToolUse": [{"matcher": "*", "hooks": [old]}]}}))
        said: list[str] = []
        with mock.patch.dict(os.environ, {"AIPS_CLAUDE_SETTINGS": str(p), "AIPS_AGENT_HOME": str(self.dir / "h")}):
            easy.status(say=said.append)
            self.assertIn("older AIPS", "\n".join(said))
            self.assertEqual(easy.start(yes=True, say=lambda s: None), 0)
            self.assertTrue(easy.fails_closed(p))
            said.clear()
            easy.status(say=said.append)
            self.assertNotIn("older AIPS", "\n".join(said))

    def test_old_claude_code_is_pointed_out(self):
        for text, want in (("2.1.100 (Claude Code)", "2.1.100"), ("2.1.295 (Claude Code)", None), ("junk", None)):
            done = subprocess.CompletedProcess([], 0, text, "")
            with mock.patch.object(easy.shutil, "which", return_value="claude"), \
                    mock.patch.object(easy.subprocess, "run", return_value=done):
                self.assertEqual(easy.old_claude_code(), want)


# ------------------------------------------------------------------------------------------------- the file
class StateFileTests(Folder):
    def test_objects_survive_the_trip(self):
        inc = Incident("db", Category.SECURITY, "x", Severity.HIGH, 5.0, IncidentStatus.AWAITING_APPROVAL,
                       actions=[ActionResult("A-1", "host.isolate", "db", True, rollback={"rule": "r"})])
        inc.log(1.0, "L3", "opened")
        ap = Approval(ActionRequest("host.isolate", "db", {"n": 1}, incident_id=inc.id), "why", 2.0, 2, ["alice"])
        for x in (inc, ap, Finding("d", Category.AGENT, Severity.LOW, 1, "a", "t", tags={"k": "v"})):
            self.assertEqual(encode(decode(type(x), json.loads(json.dumps(encode(x))))), encode(x))
        self.assertEqual(decode(Incident, encode(inc)).timeline, inc.timeline)
        for hint, bad in ((Severity, 99), (list[str], [1]), (dict[str, float], {"a": "b"}), (Approval, {"id": "x"})):
            with self.assertRaises((TypeError, ValueError, KeyError)):
                decode(hint, bad)

    def test_any_change_is_noticed(self):
        f = StateFile(self.dir / "s.json", KEY)
        self.assertIsNone(f.load())
        f.save({"kill": True})
        self.assertEqual(f.load(), {"kill": True})
        good = f.path.read_text()
        for bad in (good.replace("true", "false"), good[:-9], "", "[]", "\x00"):
            f.path.write_text(bad)
            with self.assertRaises(StateDamaged):
                f.load()
        f.path.write_text(good)
        with self.assertRaises(StateDamaged):
            StateFile(f.path, b"another key").load()
        if os.name == "posix":
            f.save({})
            self.assertEqual(f.path.stat().st_mode & 0o777, 0o600)

    def test_a_failed_save_keeps_the_old_file(self):
        f = StateFile(self.dir / "s.json", KEY)
        f.save({"n": 1})
        with mock.patch.object(state_mod.os, "replace", side_effect=OSError("disk full")), self.assertRaises(OSError):
            f.save({"n": 2})
        self.assertEqual(f.load(), {"n": 1})
        self.assertEqual([p.name for p in self.dir.iterdir()], ["s.json"])


# ------------------------------------------------------------------------------------------------- restarts
class RestartTests(Folder):
    def start(self, dry_run: bool = False) -> AIPS:
        self.adapter = RecordingAdapter()
        a = AIPS(Inventory([Asset("db", "host"), Asset("web", "host")]), self.adapter,
                 config=AIPSConfig(policy=PolicyConfig(dry_run=dry_run)), playbooks=PlaybookLibrary([
                     Playbook("isolate", ["malware"], Level.L3_DECISION, [Step("host.isolate")], [Check("signal_clear")])]),
                 audit=AuditLedger(self.dir / "audit.jsonl", key=KEY))
        a.guard.register(Identity("svc"), PermissionBoundary(allow=[PermissionRule("read", "*")]))
        a.use_state(StateFile(self.dir / "state.json", KEY))
        return a

    def attack(self, a: AIPS) -> Approval:
        """A compromised host: isolating it is HIGH risk and waits for two people."""
        a.ingest_findings([Finding("t", Category.SECURITY, Severity.CRITICAL, 0.99, "db", "malware", signal="malware")])
        a.tick()
        return next(p for p in a.approvals.pending() if p.request.kind == "host.isolate")

    def test_kill_switch_freeze_and_appeal(self):
        a = self.start()
        a.set_kill_switch(True, "alice", "testing")
        a.guard.freeze("svc", "stolen key", a.clock.now())
        ap = a.submit_appeal("svc", "bob", "it was me")
        b = self.start()
        self.assertTrue(b.policy.kill_switch)
        self.assertTrue(b.guard.is_frozen("svc"))
        self.assertFalse(b.guard.evaluate(AccessEvent("svc", "read", "x", b.clock.now())).allowed)
        b.review_appeal(ap["id"], "alice", True, allow_action="write")
        b.set_kill_switch(False, "alice")
        c = self.start()
        self.assertFalse(c.policy.kill_switch)
        self.assertFalse(c.guard.is_frozen("svc"))
        self.assertTrue(c.guard.evaluate(AccessEvent("svc", "write", "x", c.clock.now())).allowed, "the appeal's new rule")

    def test_a_waiting_approval_is_finished_after_the_restart(self):
        a = self.start()
        ap = self.attack(a)
        a.approve(ap.id, "alice")
        b = self.start()
        again = b.approvals.get(ap.id)
        self.assertEqual((again.status, again.approvers), (ApprovalStatus.PENDING, ["alice"]))
        with self.assertRaises(ValueError):
            b.approve(ap.id, "ALICE ")                             # still one person
        b.approve(ap.id, "bob")
        c = self.start()                                           # approved, and AIPS stops before acting on it
        c.tick()
        self.assertEqual([r.kind for r in self.adapter.calls].count("host.isolate"), 1)
        d = self.start()
        d.tick()
        self.assertNotIn("host.isolate", [r.kind for r in self.adapter.calls], "an approval works once")

    def test_a_crash_during_an_approved_action_does_not_repeat_it(self):
        a = self.start()
        ap = self.attack(a)
        a.approve(ap.id, "alice")
        a.approve(ap.id, "bob")
        real = self.adapter.execute

        def die(req):
            real(req)
            raise KeyboardInterrupt
        saves = []
        self.adapter.execute = die
        save = a.state.save
        a.state.save = lambda d: (save(d) if not saves else None, saves.append(1))     # nothing is saved after the crash
        with self.assertRaises(KeyboardInterrupt):
            a.tick()
        self.assertEqual(self.adapter.calls[-1].kind, "host.isolate")
        b = self.start()
        b.tick()
        self.assertNotIn("host.isolate", [r.kind for r in self.adapter.calls])

    def test_ids_are_not_reused(self):
        ap = self.attack(self.start())
        n = int(ap.id.split("-")[1])
        from aips.core.models import reset_ids
        reset_ids()                                                # what a new process starts with
        self.start()
        self.assertGreater(int(new_id("APR").split("-")[1]), n)

    def test_lost_or_damaged_state_starts_with_the_kill_switch_on(self):
        for spoil in (lambda p: p.unlink(), lambda p: p.write_text("{}"),
                      lambda p: p.write_text(p.read_text().replace("svc", "abc")),
                      lambda p: StateFile(p, KEY).save({"last_id": 1})):
            with self.subTest():
                shutil.rmtree(self.dir)
                a = self.start()
                a.guard.freeze("svc", "stolen", 1.0)
                a.save_state()
                self.assertFalse(a.policy.kill_switch)
                spoil(self.dir / "state.json")
                b = self.start()
                self.assertTrue(b.policy.kill_switch)
                self.assertEqual(len(b.audit.records("state.lost")), 1)
                b.set_kill_switch(False, "alice")                  # a human looked: normal from here on
                self.assertFalse(self.start().policy.kill_switch)

    def test_an_old_copy_can_not_release_the_kill_switch(self):
        a = self.start()
        old = (self.dir / "state.json").read_text()
        a.set_kill_switch(True, "alice")
        (self.dir / "state.json").write_text(old)
        self.assertTrue(self.start().policy.kill_switch)

    def test_leaving_dry_run_starts_afresh(self):
        a = self.start(dry_run=True)
        self.attack(a)
        self.assertTrue(self.start(dry_run=True).engine.active())
        b = self.start(dry_run=False)
        self.assertEqual((b.engine.incidents, b.approvals.pending()), ({}, []))

    def test_valves_are_opened_again(self):
        a = self.start()
        a.traffic.throttle("web", "ingress", 0.5, "overload", 1.0)
        a.traffic.release("web", "over", 2.0, "ingress")
        a.save_state()
        b = self.start()
        self.assertEqual(b.traffic.position("web", "ingress"), 0.5)
        b.tick()
        b.tick()
        self.assertEqual(b.traffic.position("web", "ingress"), 1.0)

    def test_a_disk_problem_is_reported_once_and_protection_goes_on(self):
        a = self.start()
        with mock.patch.object(a.state, "save", side_effect=OSError("disk full")), self.assertLogs("aips", "ERROR") \
                if logging.root.manager.disable < logging.ERROR else mock.patch.object(a.state, "save",
                                                                                       side_effect=OSError("disk full")):
            a.tick()
            a.tick()
        self.assertEqual(a.counters["state_errors"], 2)
        self.assertEqual(sum("save its state" in str(n) for n in a.notifier.outbox), 1)

    def test_disasters_are_handled_across_a_restart(self):
        """Kill AIPS and start a new one from its files at different moments of the same disaster."""
        for name, moments in (("service_crash", (21, 22)), ("credential_misuse", (21,)), ("ransomware", (23, 27)),
                              ("false_freeze_appeal", (22,)), ("traffic_surge", (24,))):
            for tick in moments:
                with self.subTest(name, tick=tick):
                    res = run_restarted(name, {tick}, self.dir / f"{name}{tick}")
                    self.assertTrue(res.passed, [(c.name, c.detail) for c in res.checks if not c.ok])


def run_restarted(name: str, ticks: set[int], folder: Path, seed: int = 3):
    whole = SimEnvironment.run

    def run(env, n):
        for _ in range(n):
            whole(env, 1)
            if env.tick_no in ticks:
                restart(env, folder)
    with mock.patch.object(SimEnvironment, "run", run):
        return run_scenario(name, seed=seed)[0]


def restart(env: SimEnvironment, folder: Path) -> None:
    old = env.aips
    f = StateFile(folder / "state.json", KEY)
    if old.state is None:
        old.use_state(f)
    old.save_state()
    new = AIPS(env.inventory, old.adapter, old.sources, clock=env.clock, config=old.config, audit=old.audit,
               baselines=old.baselines, backup=old.backup, experience=old.experience, notifier=old.notifier)
    for iid, ident in old.guard.identities.items():
        new.guard.register(ident, old.guard.boundaries[iid])
    new.use_state(f)
    new.bus.subscribe("finding.l1", env._on_finding)
    for v in old.traffic.valves():                                 # the scenario's own checks read the full history
        new.traffic.valve(v.asset_id, v.kind).history[:0] = v.history
    env.aips = new


# ------------------------------------------------------------------------------------------------- people
class PeopleTests(Folder):
    SHARED, ALICE, BOB = "s" * 32, "a" * 32, "b" * 32

    def api(self, people):
        self.aips = AIPS(Inventory([Asset("db", "host")]), RecordingAdapter())
        srv = serve(self.aips, "127.0.0.1", 0, self.SHARED, people=people)
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        self.port = srv.server_address[1]

    def post(self, token, path, **body):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            c.request("POST", path, json.dumps(body), {"Authorization": f"Bearer {token}"})
            r = c.getresponse()
            return r.status, json.loads(r.read())
        finally:
            c.close()

    def high_risk(self) -> str:
        return self.aips.approvals.submit(ActionRequest("host.isolate", "db"), "test", 2).id

    def test_two_approvals_need_two_people(self):
        self.api({"Alice": self.ALICE, "bob": self.BOB})
        url = f"/approvals/{self.high_risk()}/approve"
        self.assertEqual(self.post(self.SHARED, url, approver="carol")[0], 403)
        self.assertEqual(self.post(self.ALICE, url)[1]["approvers"], ["alice"])        # the token says who it is
        self.assertEqual(self.post(self.ALICE, url, approver="bob")[0], 403)
        self.assertEqual(self.post(self.ALICE, url, approver=" ALICE ")[0], 400)       # already approved
        self.assertEqual(self.post(self.BOB, url)[1]["status"], "approved")

    def test_the_shared_token_reports_but_does_not_decide(self):
        self.api({"alice": self.ALICE})
        self.assertEqual(self.post(self.SHARED, "/access-events", identity_id="x", action="r", resource="y")[0], 200)
        self.assertEqual(self.post(self.SHARED, "/killswitch", engaged=True, by="monitoring")[0], 200)
        self.assertEqual(self.post(self.SHARED, "/killswitch", engaged=False, by="monitoring")[0], 403)
        self.assertEqual(self.post(self.SHARED, "/killswitch", engaged=False, by="alice")[0], 403)
        self.assertEqual(self.post(self.SHARED, "/killswitch", engaged=True, by="  ")[0], 400)
        self.assertTrue(self.aips.policy.kill_switch)
        for path, body in (("/approvals/x/reject", {"approver": "alice"}), ("/baselines/db", {"approved_by": "alice"}),
                           ("/agents/x/release", {"by": "alice"}), ("/incidents/x/close", {"by": "a", "resolution": "r"}),
                           ("/appeals/x/review", {"reviewer": "alice", "grant": True})):
            self.assertEqual(self.post(self.SHARED, path, **body)[0], 403, path)
        self.assertEqual(self.post(self.ALICE, "/killswitch", engaged=False)[0], 200)
        self.assertEqual(self.aips.audit.records("killswitch.")[-1].actor, "alice")
        self.assertEqual(self.post("x" * 32, "/killswitch", engaged=True)[0], 401)

    def test_one_shared_token_is_one_person(self):
        self.api(None)
        url = f"/approvals/{self.high_risk()}/approve"
        self.assertEqual(self.post(self.SHARED, url, approver="alice")[0], 200)
        status, answer = self.post(self.SHARED, url, approver="bob")
        self.assertEqual(status, 403)
        self.assertIn("[api.people]", answer["error"])

    def test_bad_token_lists_are_refused(self):
        for people in ({"a": "short"}, {"a": self.SHARED}, {"a": self.ALICE, "b": self.ALICE},
                       {"Bob": self.BOB, " bob": self.ALICE}, {" ": self.ALICE}):
            with self.assertRaises(ValueError):
                self.api(people)

    def test_people_come_from_the_config(self):
        from aips.config import ConfigError, api_people
        cfg = {"api": {"people": {"alice": "AIPS_T_ALICE"}}}
        with mock.patch.dict(os.environ, {"AIPS_T_ALICE": self.ALICE}):
            self.assertEqual(api_people(cfg), {"alice": self.ALICE})
        with self.assertRaises(ConfigError):
            api_people(cfg)
        self.assertEqual(api_people({}), {})


if __name__ == "__main__":
    unittest.main()
