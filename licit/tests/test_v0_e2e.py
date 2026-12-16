"""Licit v0 end to end on 127.0.0.1: the whole journey as real processes.

Inferred · Licit dev runner builder (Claude Opus 5.5), 16 Dec 2026. Contract in `licit/V0.md`.

Starts broker, relay, front and console through `licit.dev.start()` with a temp home, then:
claim the owner, choose team as founder, invite and accept a teammate, add a shared
`github` tool and its key, pair a device with the real `licit` command line, run
`licit tools` and one GitHub read, check the teammate sees the tool, stop the agent and see
it refused, read `/api/activity`, and check the fake key appears in no reply, log or database.

Provider calls go to `connectors/fakes` through `licit.dev`'s test-only broker hook
(`fake_providers=True`). Steps run in order (test_01 ... test_10); a step whose earlier step
failed or was skipped is skipped with the reason.
"""

from __future__ import annotations

import http.client
import importlib.util
import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

GATEWAY = Path(__file__).resolve().parents[2]
FAKE_KEY = "ghp_FAKE_TEST_ONLY_" + secrets.token_hex(12)  # obviously fake, unique per run
REPO = "acme/gateway"  # granted repo in connectors/fakes/github_fake.py


def _have(mod: str) -> bool:
    try:
        return importlib.util.find_spec(mod) is not None
    except (ImportError, ValueError):
        return False


MISSING = [m for m in ("licit.serve", "licit.intake", "licit.console", "licit.console.app") if not _have(m)]


class Client:
    """A tiny JSON client with one session cookie, like a browser tab."""

    def __init__(self, port: int, seen: list[bytes]) -> None:
        self.port = port
        self.cookie: str | None = None
        self.csrf: str | None = None
        self.seen = seen

    def call(self, method: str, path: str, body: dict | None = None) -> tuple[int, dict]:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=15)
        headers = {"accept": "application/json"}
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            headers["content-type"] = "application/json"
        if self.cookie:
            headers["cookie"] = self.cookie
        if self.csrf and method in ("POST", "DELETE"):
            headers["x-licit-csrf"] = self.csrf
        try:
            conn.request(method, path, body=data, headers=headers)
            resp = conn.getresponse()
            raw = resp.read()
            for k, v in resp.getheaders():
                if k.lower() == "set-cookie" and v.startswith("licit_session="):
                    val = v.split(";", 1)[0]
                    self.cookie = None if val == "licit_session=" else val
        finally:
            conn.close()
        self.seen.append(raw)
        try:
            return resp.status, json.loads(raw.decode()) if raw else {}
        except ValueError:
            return resp.status, {"_raw": raw.decode("utf-8", "replace")}

    def load_csrf(self) -> dict:
        status, me = self.call("GET", "/api/me")
        if status != 200:
            raise AssertionError(f"/api/me answered {status}: {me}")
        self.csrf = me["csrf"]
        return me


@unittest.skipIf(MISSING, f"v0 modules not present yet: {', '.join(MISSING)}")
class V0EndToEnd(unittest.TestCase):
    devrun = None
    tmp: Path

    @classmethod
    def setUpClass(cls) -> None:
        from licit import dev

        cls.t0 = time.monotonic()
        cls.tmp = Path(tempfile.mkdtemp(prefix="licit-e2e-"))
        cls.home = cls.tmp / "home"
        cls.agent_home = cls.tmp / "agent"
        cls.cfg_path, cls.cfg, cls.owner_token, _ = dev.prepare(cls.home, any_ports=True)
        cls.seen: list[bytes] = []  # every reply body (HTTP and CLI output)
        cls.done: set[str] = set()
        cls.why: dict[str, str] = {}
        try:
            cls.devrun = dev.start(cls.home, cfg_path=cls.cfg_path, fake_providers=True, health_timeout=25)
        except dev.DevError as exc:
            shutil.rmtree(cls.tmp, ignore_errors=True)
            raise unittest.SkipTest(f"licit.dev could not start the v0 processes: {exc}") from None
        cls.port = cls.cfg.console_port
        cls.origin = cls.cfg.public_origin
        cls.owner = Client(cls.port, cls.seen)
        cls.mate = Client(cls.port, cls.seen)

    @classmethod
    def tearDownClass(cls) -> None:
        if cls.devrun is not None:
            cls.devrun.stop()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    # ------------------------------------------------------------ helpers

    def needs(self, *steps: str) -> None:
        for s in steps:
            if s not in self.done:
                self.skipTest(f"needs step '{s}', which did not pass ({self.why.get(s, 'failed')})")

    def mark(self, step: str) -> None:
        type(self).done.add(step)

    def licit(self, *args: str, timeout: float = 30) -> subprocess.CompletedProcess:
        env = dict(os.environ, LICIT_HOME=str(self.agent_home), PYTHONPATH=str(GATEWAY))
        p = subprocess.run([sys.executable, "-m", "licit.cli", *args], cwd=GATEWAY, env=env,
                           capture_output=True, text=True, timeout=timeout)
        self.seen.append((p.stdout + p.stderr).encode())
        return p

    def ok(self, client: Client, method: str, path: str, body: dict | None = None) -> dict:
        status, reply = client.call(method, path, body)
        self.assertEqual(status, 200, f"{method} {path} answered {status}: {reply}")
        return reply

    # ------------------------------------------------------------ steps

    def test_01_claim_owner(self) -> None:
        state = self.ok(self.owner, "GET", "/api/state")
        self.assertEqual(state, {"claimed": False, "signed_in": False, "org_set": False})
        status, _ = self.owner.call("POST", "/api/claim", {"token": "wrong-token-value", "email": "a@example.com",
                                                           "name": "A", "password": "correct horse battery 1"})
        self.assertEqual(status, 403)
        self.ok(self.owner, "POST", "/api/claim", {"token": self.owner_token, "email": "founder@example.com",
                                                   "name": "Fay Founder", "password": "fake-pass-founder-123"})
        me = self.owner.load_csrf()
        self.assertEqual(me["role"], "founder")
        type(self).founder_person = me["person"]
        status, _ = self.owner.call("POST", "/api/claim", {"token": self.owner_token, "email": "b@example.com",
                                                           "name": "B", "password": "fake-pass-second-123"})
        self.assertIn(status, (403, 409), "a second claim must be refused")
        self.mark("claim")

    def test_02_team_as_founder(self) -> None:
        self.needs("claim")
        status, reply = self.owner.call("POST", "/api/org", {"mode": "team", "name": "Test Co", "founder": False})
        self.assertEqual((status, reply.get("error")), (403, "not_founder"))
        self.ok(self.owner, "POST", "/api/org", {"mode": "team", "name": "Test Co", "founder": True})
        me = self.owner.load_csrf()
        self.assertEqual(me["org"], {"mode": "team", "name": "Test Co"})
        self.mark("org")

    def test_03_invite_and_accept(self) -> None:
        self.needs("org")
        inv = self.ok(self.owner, "POST", "/api/invites", {"email": "mate@example.com", "name": "Mo Mate"})
        self.assertFalse(inv["emailed"], "no mail key is set, so nothing should be emailed")
        frag = urlsplit(inv["invite_url"]).fragment  # "/join?token=..."
        token = parse_qs(frag.split("?", 1)[1])["token"][0]
        check = self.ok(self.mate, "POST", "/api/invites/check", {"token": token})
        self.assertEqual((check["valid"], check["email"]), (True, "mate@example.com"))
        self.ok(self.mate, "POST", "/api/invites/accept", {"token": token, "name": "Mo Mate",
                                                          "password": "fake-pass-mate-1234"})
        me = self.mate.load_csrf()
        self.assertEqual(me["role"], "member")
        people = self.ok(self.owner, "GET", "/api/people")
        self.assertEqual({p["email"] for p in people["people"]}, {"founder@example.com", "mate@example.com"})
        self.assertTrue(all(i["accepted"] for i in people["invites"]))
        self.mark("invite")

    def test_04_shared_github_tool_and_key(self) -> None:
        self.needs("claim")
        self.ok(self.owner, "POST", "/api/tools", {"connector": "github", "name": "github", "scope": "shared",
                                                   "workspace": "acme", "resources": [REPO]})
        reply = self.ok(self.owner, "POST", "/api/tools/github/key", {"value": FAKE_KEY})
        self.assertEqual(reply, {"ok": True})
        tools = {t["name"]: t for t in self.ok(self.owner, "GET", "/api/tools")["tools"]}
        self.assertIn("github", tools)
        self.assertEqual(tools["github"]["scope"], "shared")
        self.assertTrue(tools["github"]["key_set"], tools["github"])
        self.mark("tool")

    def test_05_pair_device_with_cli(self) -> None:
        self.needs("claim")
        env = dict(os.environ, LICIT_HOME=str(self.agent_home), PYTHONPATH=str(GATEWAY))
        proc = subprocess.Popen(
            [sys.executable, "-m", "licit.cli", "login", "--url", self.origin, "--label", "e2e-laptop",
             "--poll-interval", "0.3", "--timeout", "30"],
            cwd=GATEWAY, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            code = None
            deadline = time.monotonic() + 15
            while code is None and time.monotonic() < deadline:
                line = proc.stderr.readline()
                if not line:
                    break
                if line.startswith("Pairing code:"):
                    code = line.split(":", 1)[1].strip()
            if code is None:
                proc.kill()
                out, err = proc.communicate(timeout=5)
                self.fail(f"licit login printed no pairing code: {out} {err}")
            pending = self.ok(self.owner, "GET", "/api/agents")["pending"]
            self.assertTrue(any(p["label"] == "e2e-laptop" for p in pending), pending)
            self.ok(self.owner, "POST", "/api/pairings/approve", {"code": code, "name": "laptop"})
            out, err = proc.communicate(timeout=20)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.communicate()
        self.seen.append((out + err).encode())
        self.assertEqual(proc.returncode, 0, f"licit login failed: {err}")
        self.assertTrue(json.loads(out)["approved"])
        agents = self.ok(self.owner, "GET", "/api/agents")["agents"]
        self.assertTrue(any(a["name"] == "laptop" and a["state"] == "active" for a in agents), agents)
        self.mark("pair")

    def test_06_tools_and_github_read(self) -> None:
        self.needs("pair", "tool")
        # The front learns about new broker connections on its refresh loop (every 15 s).
        deadline = time.monotonic() + 20
        listed = None
        while time.monotonic() < deadline:
            p = self.licit("tools")
            self.assertEqual(p.returncode, 0, f"licit tools failed: {p.stderr}")
            listed = p.stdout
            if "github" in listed:
                break
            time.sleep(1.0)
        self.assertIn("github", listed or "", f"github never appeared in `licit tools`: {listed}")
        p = self.licit("github", "repo", "read", REPO)
        self.assertEqual(p.returncode, 0, f"GitHub read failed: {p.stdout} {p.stderr}")
        self.assertIn(REPO, p.stdout)
        self.mark("read")

    def test_07_teammate_sees_shared_tool(self) -> None:
        self.needs("invite", "tool")
        tools = {t["name"]: t for t in self.ok(self.mate, "GET", "/api/tools")["tools"]}
        self.assertIn("github", tools, "the teammate should see the shared tool")
        self.assertEqual(tools["github"]["scope"], "shared")
        self.assertTrue(tools["github"]["granted"])
        self.mark("mate_tool")

    def test_08_stopped_agent_is_refused(self) -> None:
        self.needs("read")
        self.ok(self.owner, "POST", f"/api/agents/{self.founder_person}/laptop/stop")
        agents = self.ok(self.owner, "GET", "/api/agents")["agents"]
        self.assertTrue(any(a["name"] == "laptop" and a["state"] == "stopped" for a in agents), agents)
        p = self.licit("github", "repo", "read", REPO)
        self.assertNotEqual(p.returncode, 0, f"a stopped agent must be refused: {p.stdout}")
        self.assertNotIn('"repo"', p.stdout)
        self.mark("stop")

    def test_09_activity_has_no_content(self) -> None:
        self.needs("read")
        items = self.ok(self.owner, "GET", "/api/activity?limit=50")["items"]
        self.assertTrue(items, "activity should not be empty after a GitHub read")
        reads = [i for i in items if "github" in (i.get("command") or "")]
        self.assertTrue(reads, items)
        self.assertTrue(any(i["agent"] == "laptop" for i in reads), reads)
        blob = json.dumps(items)
        self.assertNotIn(REPO, blob, "activity must not carry arguments")
        self.assertNotIn("README", blob)
        self.assertNotIn(FAKE_KEY, blob)
        self.mark("activity")

    def test_10_key_never_leaks(self) -> None:
        self.needs("tool")
        key = FAKE_KEY.encode()
        for raw in self.seen:
            self.assertNotIn(key, raw, "the key appeared in a reply")
        files = list((self.home / "logs").glob("*.log"))
        files += [Path(self.cfg.front_data) / "front.sqlite", Path(self.cfg.console_data) / "console.sqlite"]
        files += [f for f in Path(self.cfg.front_data).glob("front.sqlite*")]
        files += [f for f in Path(self.cfg.console_data).glob("console.sqlite*")]
        files += [f for f in self.agent_home.rglob("*") if f.is_file()]
        self.assertTrue((Path(self.cfg.console_data) / "console.sqlite").exists())
        for f in files:
            if f.exists():
                self.assertNotIn(key, f.read_bytes(), f"the key appeared in {f.name}")
        for f in (self.home / "logs").glob("*.log"):
            self.assertNotIn(self.owner_token.encode(), f.read_bytes(), f"the owner token appeared in {f.name}")
        self.assertLess(time.monotonic() - self.t0, 90)


if __name__ == "__main__":
    unittest.main()
