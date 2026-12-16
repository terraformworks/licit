"""Tests for `licit/console/static/install.sh` (review F-09).

Runs the script with `sh` in a temporary home, with a fake `uv` first on PATH, so it
never fetches anything and never touches the real home folder.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "console" / "static" / "install.sh"
HOSTILE = "a'b;echo INJECTED-SEMI >&2;#$(echo INJECTED-SUB)`echo INJECTED-BT` x"


@unittest.skipUnless(shutil.which("sh") and shutil.which("sed") and shutil.which("grep"),
                     "needs sh, sed and grep")
class InstallScriptTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.home = self.root / "home"
        self.home.mkdir()
        fake_bin = self.root / "bin"
        fake_bin.mkdir()
        uv = fake_bin / "uv"
        uv.write_text('#!/bin/sh\nprintf "FAKEUV-RAN\\n%s\\n" "$PYTHONPATH"\n')
        uv.chmod(0o755)
        self.env = {"HOME": str(self.home), "PATH": f"{fake_bin}:/usr/bin:/bin"}

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def code_dir(self, name: str) -> Path:
        src = self.root / name
        (src / "licit").mkdir(parents=True)
        (src / "licit" / "cli.py").write_text("# stand-in\n")
        return src

    def install(self, *args: str, src: Path | None = None) -> subprocess.CompletedProcess:
        env = dict(self.env)
        if src is not None:
            env["LICIT_SRC"] = str(src)
        return subprocess.run(["sh", str(SCRIPT), *args], env=env, cwd=str(self.root),
                              capture_output=True, text=True, timeout=30)

    @property
    def target(self) -> Path:
        return self.home / ".local" / "bin" / "licit"

    def test_hostile_folder_name_is_never_run(self) -> None:
        src = self.code_dir(HOSTILE)
        r = self.install("https://licit.example.test", src=src)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn("INJECTED", r.stdout + r.stderr)
        run = subprocess.run([str(self.target), "--help"], env=self.env, capture_output=True,
                             text=True, timeout=30)
        self.assertNotIn("INJECTED", run.stderr)
        self.assertEqual(run.returncode, 0, run.stderr)
        # The folder name arrived exactly, as text: nothing in it was run or substituted.
        self.assertEqual(run.stdout, f"FAKEUV-RAN\n{src}\n")
        self.assertIn("licit login --url https://licit.example.test", r.stdout)

    def test_folder_name_with_a_line_break_is_refused(self) -> None:
        src = self.code_dir("bad\necho INJECTED-NL")
        r = self.install(src=src)
        self.assertNotEqual(r.returncode, 0)
        self.assertFalse(self.target.exists())

    def test_address_is_checked_strictly(self) -> None:
        src = self.code_dir("plain")
        for bad in ("https://licit.example.test;echo INJECTED", "https://licit.example.test\nrm -rf x",
                    "http://licit.example.test", "http://localhost.evil.test", "https://x.test/path",
                    "https://user@x.test", "`echo INJECTED`", "https://x.test:99999999"):
            r = self.install(bad, src=src)
            self.assertEqual(r.returncode, 2, bad)
            self.assertNotIn("INJECTED", r.stdout + r.stderr)
            self.assertFalse(self.target.exists(), bad)
        for good in ("https://abc123.execute-api.eu-west-1.amazonaws.com", "https://licit.example.test:8443/",
                     "http://127.0.0.1:8080"):
            r = self.install(good, src=src)
            self.assertEqual(r.returncode, 0, (good, r.stderr))
            self.assertIn("licit login --url " + good.rstrip("/"), r.stdout)
            os.remove(self.target)


if __name__ == "__main__":
    unittest.main()
