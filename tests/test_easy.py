"""The simple commands: aips start / status / unfreeze / stop, as a new user would run them."""

from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from aips import easy
from aips.agents import claude_code


class EasyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="aips-easy-"))
        self.settings = self.tmp / "claude" / "settings.json"
        self.env = mock.patch.dict(os.environ, {"AIPS_CLAUDE_SETTINGS": str(self.settings),
                                                "AIPS_AGENT_HOME": str(self.tmp / "state")})
        self.env.start()
        self.out: list[str] = []

    def tearDown(self):
        self.env.stop()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def say(self, line: str) -> None:
        self.out.append(line)

    def text(self) -> str:
        return "\n".join(self.out)

    def run_start(self, answer: str = "y", **kw) -> int:
        return easy.start(ask=lambda _q: answer, say=self.say, **kw)

    def test_start_on_a_fresh_computer(self):
        self.assertEqual(self.run_start(), 0, self.text())
        cmd = easy.hook_command(self.settings)
        self.assertIn("aips agent hook", cmd)
        self.assertIn(sys.executable, cmd)
        self.assertIn("You're protected", self.text())
        self.assertEqual(self.text().count("[ok]"), 4, self.text())        # installed + 3 self-checks

    def test_start_keeps_existing_settings_and_backs_them_up(self):
        self.settings.parent.mkdir(parents=True)
        mine = {"model": "opus", "hooks": {"PreToolUse": [{"matcher": "Bash",
                                                            "hooks": [{"type": "command", "command": "my-linter"}]}]}}
        self.settings.write_text(json.dumps(mine))
        self.assertEqual(self.run_start(), 0)
        data = json.loads(self.settings.read_text())
        self.assertEqual(data["model"], "opus")
        self.assertIn("my-linter", json.dumps(data["hooks"]["PreToolUse"]))
        backups = list(self.settings.parent.glob("settings.json.aips-backup-*"))
        self.assertEqual(len(backups), 1)
        self.assertEqual(json.loads(backups[0].read_text()), mine)

    def test_saying_no_changes_nothing(self):
        self.assertEqual(self.run_start("n"), 1)
        self.assertFalse(self.settings.exists())

    def test_no_keyboard_changes_nothing_and_explains(self):
        def eof(_q):
            raise EOFError
        self.assertEqual(easy.start(ask=eof, say=self.say), 2)
        self.assertFalse(self.settings.exists())
        self.assertIn("aips start --yes", self.text())

    def test_running_start_twice_installs_once(self):
        self.run_start()
        self.run_start()
        hooks = json.loads(self.settings.read_text())["hooks"]
        self.assertEqual(len(hooks["PreToolUse"]), 1)
        self.assertEqual(len(hooks["PostToolUse"]), 1)

    def test_broken_settings_file_is_left_alone(self):
        self.settings.parent.mkdir(parents=True)
        self.settings.write_text("{ not json")
        self.assertEqual(self.run_start(), 1)
        self.assertEqual(self.settings.read_text(), "{ not json")
        self.assertIn("isn't valid JSON", self.text())

    def test_status_off_on_and_frozen(self):
        self.assertEqual(easy.status(say=self.say), 1)
        self.assertIn("AIPS is OFF", self.text())
        self.run_start()
        self.out.clear()
        g = claude_code.load_guard()
        g.freeze("claude-code/abc12345", "critical action blocked: rm -rf ~")
        g.store.close()
        self.assertEqual(easy.status(say=self.say), 0)
        self.assertIn("AIPS is ON", self.text())
        self.assertIn("claude-code/abc12345", self.text())
        self.assertIn("aips unfreeze", self.text())

    def test_status_notices_a_broken_install(self):
        self.settings.parent.mkdir(parents=True)
        claude_code.install(self.settings, python=str(self.tmp / "gone" / "python"))
        self.assertEqual(easy.status(say=self.say), 1)
        self.assertIn("BROKEN", self.text())

    def test_unfreeze_the_only_frozen_agent(self):
        g = claude_code.load_guard()
        g.freeze("claude-code/abc12345", "test")
        g.store.close()
        self.assertEqual(easy.unfreeze(ask=lambda _q: "n", say=self.say), 1)      # asks first
        self.assertEqual(easy.unfreeze(ask=lambda _q: "y", say=self.say), 0)
        g = claude_code.load_guard()
        self.assertFalse(g.is_frozen("claude-code/abc12345"))
        g.store.close()

    def test_unfreeze_asks_which_when_several(self):
        g = claude_code.load_guard()
        g.freeze("a", "x")
        g.freeze("b", "x")
        g.store.close()
        self.assertEqual(easy.unfreeze(ask=lambda _q: "y", say=self.say), 2)
        self.assertEqual(easy.unfreeze(everyone=True, yes=True, say=self.say), 0)

    def test_stop_removes_only_aips(self):
        self.settings.parent.mkdir(parents=True)
        self.settings.write_text(json.dumps({"hooks": {"PreToolUse": [
            {"matcher": "Bash", "hooks": [{"type": "command", "command": "my-linter"}]}]}}))
        self.run_start()
        self.assertEqual(easy.stop(yes=True, say=self.say), 0)
        data = json.loads(self.settings.read_text())
        self.assertIsNone(easy.hook_command(self.settings))
        self.assertEqual(data["hooks"], {"PreToolUse": [{"matcher": "Bash",
                                                         "hooks": [{"type": "command", "command": "my-linter"}]}]})
        self.assertEqual(easy.stop(yes=True, say=self.say), 0)                    # already off is fine

    def test_cli_wiring(self):
        from aips.cli import main
        self.assertEqual(main(["start", "--yes"]), 0)
        self.assertEqual(main(["status"]), 0)
        self.assertEqual(main(["stop", "--yes"]), 0)
        self.assertEqual(main(["status"]), 1)


if __name__ == "__main__":
    unittest.main()
