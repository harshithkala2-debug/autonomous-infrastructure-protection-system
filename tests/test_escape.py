"""Assessment A1: can a sandboxed command get out? Run on Linux, Windows and macOS in CI; each OS is its own evidence.

Covers reads of the real home folder by non-Python programs, symlinks in and out of the jail, path tricks,
inherited secrets, and failing closed when the kernel rule can't be applied.
"""

from __future__ import annotations

import os
import shutil
import sys
import tempfile
import unittest
import uuid
from pathlib import Path
from unittest import mock

from aips.agents import oslock
from aips.agents.guard import AgentGuard
from aips.agents.sandbox import HybridSandbox, LocalSandbox, SandboxLimits

KIND = oslock.describe([], True)[0]          # landlock | seatbelt | none
KERNEL = KIND in ("landlock", "seatbelt")
PY = f'"{sys.executable}"'


def can_symlink() -> bool:
    d = Path(tempfile.mkdtemp())
    try:
        (d / "l").symlink_to(d / "t")
        return True
    except (OSError, NotImplementedError):
        return False
    finally:
        shutil.rmtree(d, ignore_errors=True)


class EscapeTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="aips-esc-"))
        self.ws = self.root / "ws"
        self.ws.mkdir()
        (self.ws / "app.py").write_text("print('hello')\n")
        self.sb = LocalSandbox(self.root / "jails", SandboxLimits(timeout_s=60))
        self.secret = "AIPS-CANARY-" + uuid.uuid4().hex
        self.canary = Path.home() / f".aips_escape_canary_{uuid.uuid4().hex[:8]}"
        self.canary.write_text(self.secret)

    def tearDown(self):
        self.canary.unlink(missing_ok=True)
        for j in list(self.sb.jobs):
            self.sb.cleanup(j)
        shutil.rmtree(self.root, ignore_errors=True)

    def out(self, res):
        return (res.stdout or "") + (res.stderr or "")

    # -- reads of the real home folder -----------------------------------------------------------------------
    @unittest.skipUnless(KERNEL, "kernel read confinement is Linux (Landlock) / macOS (Seatbelt) only")
    def test_non_python_program_cannot_read_home(self):
        res = self.sb.run(f'cat "{self.canary}"', self.ws)
        self.assertNotIn(self.secret, self.out(res), res.isolation)
        self.assertTrue(any("home folder" in i for i in res.isolation), res.isolation)

    @unittest.skipUnless(KERNEL, "kernel read confinement is Linux (Landlock) / macOS (Seatbelt) only")
    def test_python_cannot_read_home_either(self):
        res = self.sb.run(f"{PY} -c \"print(open(r'{self.canary}').read())\"", self.ws)
        self.assertNotIn(self.secret, self.out(res))

    @unittest.skipUnless(KERNEL, "kernel read confinement is Linux (Landlock) / macOS (Seatbelt) only")
    def test_normal_work_still_runs_under_read_confinement(self):
        res = self.sb.run(f"{PY} app.py && ls && echo done", self.ws)
        self.assertEqual(res.exit_code, 0, self.out(res))
        self.assertIn("hello", res.stdout)
        self.assertIn("done", res.stdout)

    def test_opt_in_read_home_is_explicit(self):
        if not KERNEL:
            self.skipTest("no kernel read confinement here")
        lim = SandboxLimits(timeout_s=60, read_home=True)
        res = self.sb.run(f'cat "{self.canary}"', self.ws, limits=lim)
        self.assertIn(self.secret, res.stdout)                 # only when the operator asks for it

    # -- symlinks --------------------------------------------------------------------------------------------
    def test_symlink_in_workspace_is_not_followed_into_the_jail(self):
        if not can_symlink():
            self.skipTest("this account can't create symlinks")
        (self.ws / "notes.txt").symlink_to(self.canary)
        job, work = self.sb.prepare(self.ws)
        self.assertFalse((work / "notes.txt").exists())
        self.assertTrue((work / "app.py").exists())

    def test_symlink_made_in_the_jail_is_not_promoted(self):
        if not can_symlink():
            self.skipTest("this account can't create symlinks")
        hy = HybridSandbox(self.sb, AgentGuard())
        res = self.sb.run(f"{PY} -c \"import os; os.symlink(r'{self.canary}', 'leak.txt')\"", self.ws)
        if "leak.txt" not in res.changed:
            self.skipTest("the sandbox refused to create the link at all")
        report = hy.promote("agent", res, self.ws)
        self.assertNotIn("leak.txt", report["applied"])
        self.assertFalse((self.ws / "leak.txt").exists())

    def test_promote_does_not_write_through_a_symlinked_folder(self):
        if not can_symlink():
            self.skipTest("this account can't create symlinks")
        outside = self.root / "outside"
        outside.mkdir()
        res = self.sb.run(f"{PY} -c \"import os; os.makedirs('out', exist_ok=True); open('out/x.txt','w').write('x')\"",
                          self.ws)
        (self.ws / "out").symlink_to(outside, target_is_directory=True)    # the real folder is a link outside
        report = HybridSandbox(self.sb, AgentGuard()).promote("agent", res, self.ws)
        self.assertNotIn("out/x.txt", report["applied"])
        self.assertFalse((outside / "x.txt").exists())

    # -- path tricks and secrets in the environment ----------------------------------------------------------
    def test_injected_file_cannot_leave_the_work_folder(self):
        for rel in ("../work_evil/x.txt", "../../x.txt", "/etc/x.txt" if os.name != "nt" else "C:/x.txt"):
            with self.assertRaises(ValueError, msg=rel):
                self.sb.prepare(self.ws, {rel: b"x"})

    def test_inherited_secrets_are_not_visible(self):
        with mock.patch.dict(os.environ, {"AWS_SECRET_ACCESS_KEY": self.secret, "GITHUB_TOKEN": self.secret}):
            res = self.sb.run("set" if os.name == "nt" else "env", self.ws)
        self.assertNotIn(self.secret, self.out(res))

    # -- failing closed --------------------------------------------------------------------------------------
    @unittest.skipUnless(KIND == "landlock", "Landlock only")
    def test_command_does_not_run_if_the_kernel_rule_fails(self):
        marker = self.root / "ran.txt"

        def broken(*a, **k):
            raise OSError(1, "simulated landlock failure")
        with mock.patch.object(oslock, "landlock_restrict", broken):
            res = self.sb.run(f'echo x > "{marker}"; echo ran', self.ws)
        self.assertFalse(marker.exists())
        self.assertNotIn("ran", res.stdout)


@unittest.skipUnless(KIND == "landlock", "Landlock only")
class ReadAllowlistTests(unittest.TestCase):
    def test_home_left_out_python_kept(self):
        home = str(Path.home().resolve())
        allowed = oslock.read_allowlist([home], oslock.python_paths())
        self.assertNotIn(home, allowed)
        self.assertFalse(any(a == home or a.startswith(home + "/") for a in allowed
                             if not any(a.startswith(p) for p in map(os.path.realpath, oslock.python_paths()))))
        self.assertIn(os.path.realpath("/usr"), allowed)


if __name__ == "__main__":
    unittest.main()
