"""Tests for `python -m licit.serve`: init, then broker and front as real processes."""

from __future__ import annotations

import dataclasses
import http.client
import json
import os
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from typing import Any

from licit import serve, v0config
from licit.link import SignedHttpLink
from licit.ports import private_connection_id
from licit.signing import load_private_key
from licit.store import LicitStore

LIN = private_connection_id("lin", "alice")

GATEWAY = Path(__file__).resolve().parents[2]
FAKE_KEY = "ghp_FAKEFAKEFAKE_not_a_real_key"


def _free_ports(n: int) -> list[int]:
    socks, ports = [], []
    for _ in range(n):
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        socks.append(s)
        ports.append(s.getsockname()[1])
    for s in socks:
        s.close()
    return ports


def _get(port: int, path: str, *, method: str = "GET", body: Any = None, headers: dict[str, str] | None = None) -> tuple[int, Any]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
    try:
        conn.request(method, path, body=None if body is None else json.dumps(body), headers=headers or {})
        resp = conn.getresponse()
        raw = resp.read()
        return resp.status, (json.loads(raw) if raw else None)
    finally:
        conn.close()


def _wait_healthy(port: int, proc: subprocess.Popen, timeout: float = 8.0) -> None:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if proc.poll() is not None:
            raise AssertionError(f"process exited early: {proc.stderr.read() if proc.stderr else ''}")
        try:
            if _get(port, "/healthz")[0] == 200:
                return
        except OSError:
            pass
        time.sleep(0.1)
    raise AssertionError("process did not become healthy")


class ServeTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        home = Path(self._tmp.name)
        ports = _free_ports(6)
        self.cfg = dataclasses.replace(
            v0config.dev_config(home, console_port=ports[0]),
            front_port=ports[1], broker_port=ports[2], relay_port=ports[3],
            intake_port=ports[4], oauth_port=ports[5],
        )
        self.cfg_path = home / "config.json"
        self.cfg_path.write_text(self.cfg.to_json())
        self.env = dict(os.environ, LICIT_CONFIG=str(self.cfg_path), PYTHONPATH=str(GATEWAY))
        self.procs: list[subprocess.Popen] = []

    def tearDown(self) -> None:
        for p in self.procs:
            if p.poll() is None:
                p.send_signal(signal.SIGTERM)
                try:
                    p.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    p.kill()
                    p.wait()
            for stream in (p.stdout, p.stderr):
                if stream:
                    stream.close()
        self._tmp.cleanup()

    def _run(self, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, "-m", "licit.serve", *args], cwd=GATEWAY, env=self.env,
            capture_output=True, text=True, timeout=30,
        )

    def _start(self, name: str) -> subprocess.Popen:
        p = subprocess.Popen(
            [sys.executable, "-m", "licit.serve", name], cwd=GATEWAY, env=self.env,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        self.procs.append(p)
        return p

    def _mode(self, path: str | Path) -> int:
        return stat.S_IMODE(os.stat(path).st_mode)

    def test_init_files_and_idempotent(self) -> None:
        r = self._run("init")
        self.assertEqual(r.returncode, 0, r.stderr)
        c = self.cfg
        for f in (c.broker_key_file, c.relay_key_file, c.intake_token_file, c.console_token_file,
                  Path(c.front_data) / "front.key", Path(c.front_data) / "front.sqlite"):
            self.assertEqual(self._mode(f), 0o600, f)
        self.assertEqual(self._mode(Path(c.front_data) / "front.pub"), 0o644)
        self.assertEqual(self._mode(c.broker_data), 0o700)
        self.assertTrue((Path(c.broker_data) / "safe" / "licit-canary.sealed").exists())
        self.assertTrue((Path(c.relay_data) / "safe" / "licit-canary.sealed").exists())
        self.assertEqual(list(Path(c.front_data).rglob("*.sealed")), [])
        before = {p: Path(p).read_bytes() for p in (c.broker_key_file, c.intake_token_file, Path(c.front_data) / "front.key")}
        r2 = self._run("init")
        self.assertEqual(r2.returncode, 0, r2.stderr)
        for p, data in before.items():
            self.assertEqual(Path(p).read_bytes(), data)
        token = Path(c.intake_token_file).read_text().strip()
        self.assertNotIn(token, r.stderr + r.stdout + r2.stderr)

    def test_front_refuses_sealed_file_in_its_folder(self) -> None:
        self.assertEqual(self._run("init").returncode, 0)
        (Path(self.cfg.front_data) / "stray.sealed").write_text("x")
        r = self._run("front")
        self.assertEqual(r.returncode, 3)
        self.assertIn("front_data contains a sealed safe file", r.stderr)

    def test_broker_refuses_missing_key_file(self) -> None:
        self.assertEqual(self._run("init").returncode, 0)
        os.unlink(self.cfg.broker_key_file)
        r = self._run("broker")
        self.assertEqual(r.returncode, 3)
        self.assertIn("broker_key_file", r.stderr)

    def test_relay_without_module(self) -> None:
        try:
            import licit.serve_relay  # noqa: F401
        except ImportError:
            r = self._run("relay")
            self.assertEqual(r.returncode, 2)
            self.assertIn("serve_relay", r.stderr)
        else:
            self.skipTest("serve_relay exists; its own builder tests it")

    def test_broker_and_front_run_together(self) -> None:
        self.assertEqual(self._run("init").returncode, 0)
        c = self.cfg
        broker = self._start("broker")
        _wait_healthy(c.broker_port, broker)
        _wait_healthy(c.intake_port, broker)

        tok = {"x-licit-intake": Path(c.intake_token_file).read_text().strip(), "Content-Type": "application/json"}
        self.assertEqual(_get(c.intake_port, "/slots")[0], 403)
        s, b = _get(c.intake_port, "/connections", method="POST", headers=tok,
                    body={"name": "gh", "connector": "github", "owner": None, "scope": "shared",
                          "workspace": "acme", "resources": ["acme/app"]})
        self.assertEqual((s, b), (200, {"ok": True}))
        s, b = _get(c.intake_port, "/slots/gh", method="PUT", headers=tok, body={"value": FAKE_KEY, "owner": None})
        self.assertEqual((s, b), (200, {"ok": True}))
        self.assertEqual(_get(c.intake_port, "/slots", headers=tok)[1], {"slots": [{"name": "gh", "set": True}]})

        front = self._start("front")
        _wait_healthy(c.front_port, front)
        store = LicitStore(Path(c.front_data) / "front.sqlite")
        try:
            end = time.monotonic() + 5
            while store.engine_for_connection("gh") is None and time.monotonic() < end:
                time.sleep(0.1)
            self.assertEqual(store.engine_for_connection("gh"), "broker")
        finally:
            store.close()

        # The live refresh: a connection added now reaches the store through the refresher.
        s, _ = _get(c.intake_port, "/connections", method="POST", headers=tok,
                    body={"name": LIN, "connector": "linear", "owner": "alice", "scope": "private",
                          "workspace": "w", "resources": ["TEAM"]})
        self.assertEqual(s, 200)
        with tempfile.TemporaryDirectory() as t2:
            other = LicitStore(Path(t2) / "front.sqlite")
            try:
                link = SignedHttpLink(c.broker_url, load_private_key(Path(c.front_data) / "front.key"),
                                      audience="broker", allow_plain_http=True)
                ref = serve.EngineRefresher(other, {"broker": link}, interval_s=0.2)
                ref.start()
                time.sleep(0.5)
                self.assertEqual(other.engine_for_connection(LIN), "broker")
                broker.send_signal(signal.SIGTERM)
                self.assertEqual(broker.wait(timeout=5), 0)
                time.sleep(0.5)  # engine down: last good description is kept
                self.assertEqual(other.engine_for_connection(LIN), "broker")
                ref.stop()
            finally:
                other.close()

        front.send_signal(signal.SIGTERM)
        self.assertEqual(front.wait(timeout=5), 0)
        logs = front.stderr.read() + broker.stderr.read()
        self.assertIn("dev mode: one user", logs)
        self.assertIn("listening on", logs)
        self.assertNotIn(FAKE_KEY, logs)
        self.assertNotIn(tok["x-licit-intake"], logs)


class ConfigCheckTests(unittest.TestCase):
    """`v0config.from_dict` refuses settings that would weaken the console (review F-10)."""

    def base(self, **kw: Any) -> dict:
        raw = json.loads(v0config.aws_config(public_origin="https://licit.example.test",
                                             edge_secret="e" * 32, owner_token_sha256="ab" * 32).to_json())
        raw.update(kw)
        return raw

    def test_good_configs_load(self) -> None:
        self.assertEqual(v0config.from_dict(self.base()).mode, "aws")
        with tempfile.TemporaryDirectory() as d:
            dev = json.loads(v0config.dev_config(d).to_json())
            self.assertEqual(v0config.from_dict(dev).mode, "dev")

    def test_bad_configs_are_refused(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            dev = json.loads(v0config.dev_config(d).to_json())
        bad = [
            self.base(public_origin="http://localhost.evil.test"),
            self.base(public_origin="http://127.0.0.1.evil.test:8080"),
            self.base(public_origin="http://127.0.0.1:8080"),  # aws needs https
            self.base(edge_secret="x"),
            self.base(edge_secret=None),
            {**dev, "console_bind": "0.0.0.0"},
            {**dev, "public_origin": "http://localhost.evil.test:8080"},
            {},
            [],
            {"mode": "dev"},
        ]
        for raw in bad:
            with self.assertRaises(ValueError, msg=str(raw)[:80]):
                v0config.from_dict(raw)  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
