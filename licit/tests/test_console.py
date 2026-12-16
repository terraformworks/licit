"""Tests for the Licit console server (`licit/console/`).

Inferred · console backend builder, 16 Dec 2026. Runs the console in-process on a
free loopback port with a temp dev config, a real LicitStore, and small fake
intake and front servers. Every secret here is an obviously fake value.
"""

from __future__ import annotations

import contextlib
import dataclasses
import hashlib
import http.client
import io
import json
import os
import socket
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from licit import devices, v0config
from licit.console.app import Console, ConsoleServer
from licit.store import LicitStore

OWNER_TOKEN = "fake-owner-token-for-tests"
INTAKE_TOKEN = "fake-intake-token"
CONSOLE_TOKEN = "fake-console-token"
FAKE_KEY = "FAKE-KEY-VALUE-never-shown-123"


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def serve(handler_cls) -> ThreadingHTTPServer:
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


class FakeIntake(BaseHTTPRequestHandler):
    calls: list = []
    slots: dict = {}
    sent_mail: list = []

    def log_message(self, *a):
        pass

    def _reply(self, status, obj):
        data = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _handle(self):
        if self.headers.get("x-licit-intake") != INTAKE_TOKEN:
            return self._reply(403, {"error": "denied"})
        n = int(self.headers.get("content-length") or 0)
        body = json.loads(self.rfile.read(n)) if n else None
        FakeIntake.calls.append((self.command, self.path, body))
        if self.command == "POST" and self.path == "/connections":
            FakeIntake.slots.setdefault(body["name"], False)
            return self._reply(200, {"ok": True})
        if self.command == "DELETE" and self.path.startswith("/connections/"):
            FakeIntake.slots.pop(self.path.rsplit("/", 1)[1], None)
            return self._reply(200, {"ok": True})
        if self.command == "PUT" and self.path.startswith("/slots/"):
            FakeIntake.slots[self.path.rsplit("/", 1)[1]] = True
            return self._reply(200, {"ok": True})
        if self.command == "GET" and self.path == "/slots":
            return self._reply(200, {"slots": [{"name": k, "set": v} for k, v in FakeIntake.slots.items()]})
        if self.command == "POST" and self.path == "/system/email":
            FakeIntake.sent_mail.append(body)
            return self._reply(200, {"sent": False, "reason": "no_mail_key"})
        return self._reply(404, {"error": "not_found"})

    do_GET = do_POST = do_PUT = do_DELETE = _handle


class FakeFront(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _handle(self):
        n = int(self.headers.get("content-length") or 0)
        body = self.rfile.read(n) if n else b""
        echo = {"method": self.command, "path": self.path, "body": body.decode("latin-1"),
                "headers": {k.lower(): v for k, v in self.headers.items()}}
        data = json.dumps(echo).encode()
        self.send_response(201)
        self.send_header("Content-Type", "application/x-echo")
        self.send_header("mcp-session-id", "fake-session")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_GET = do_POST = do_DELETE = _handle


class Client:
    def __init__(self, port: int, headers: dict | None = None) -> None:
        self.port = port
        self.cookie: str | None = None
        self.csrf: str | None = None
        self.extra = dict(headers or {})

    def req(self, method, path, body=None, headers=None, raw=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        h = dict(self.extra)
        if self.cookie:
            h["cookie"] = self.cookie
        if self.csrf and method in ("POST", "DELETE"):
            h["x-licit-csrf"] = self.csrf
        h.update(headers or {})
        data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
        if data is not None:
            h.setdefault("content-type", "application/json")
        conn.request(method, path, body=data, headers=h)
        resp = conn.getresponse()
        payload = resp.read()
        hdrs = {k.lower(): v for k, v in resp.getheaders()}
        conn.close()
        if "set-cookie" in hdrs:
            self.cookie = hdrs["set-cookie"].split(";", 1)[0]
        try:
            parsed = json.loads(payload) if payload else None
        except ValueError:
            parsed = payload
        return resp.status, hdrs, parsed, payload

    def ok(self, method, path, body=None):
        status, _, parsed, _ = self.req(method, path, body)
        assert status == 200, (status, parsed)
        return parsed

    def refresh_csrf(self):
        self.csrf = self.ok("GET", "/api/me")["csrf"]


class ConsoleTest(unittest.TestCase):
    mode = "dev"

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        home = Path(self.tmp.name)
        FakeIntake.calls, FakeIntake.slots, FakeIntake.sent_mail = [], {}, []
        self.intake = serve(FakeIntake)
        self.front = serve(FakeFront)
        cfg = v0config.dev_config(home, owner_token_sha256=hashlib.sha256(OWNER_TOKEN.encode()).hexdigest(),
                                  console_port=free_port())
        cfg = dataclasses.replace(cfg, intake_port=self.intake.server_address[1],
                                  front_port=self.front.server_address[1], oauth_port=free_port())
        if self.mode == "aws":
            cfg = dataclasses.replace(cfg, mode="aws", edge_secret="fake-edge-secret",
                                      public_origin="https://licit.example.test")
        (home / "keys").mkdir()
        (home / "keys" / "intake.token").write_text(INTAKE_TOKEN)
        (home / "keys" / "console.token").write_text(CONSOLE_TOKEN)
        os.makedirs(cfg.front_data, mode=0o700)
        self.store = LicitStore(Path(cfg.front_data) / "front.sqlite")
        static = home / "static"
        static.mkdir()
        (static / "index.html").write_text("<!doctype html><p>console</p>")
        (static / "app.js").write_text("console.log('x')")
        self.cfg = cfg
        self.logs = io.StringIO()
        self._redirect = contextlib.redirect_stderr(self.logs)
        self._redirect.__enter__()
        self.server = ConsoleServer(Console(cfg, static_dir=static), ("127.0.0.1", cfg.console_port))
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.port = cfg.console_port

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.server.console.close()
        self._redirect.__exit__(None, None, None)
        for s in (self.intake, self.front):
            s.shutdown()
            s.server_close()
        self.store.close()
        self.tmp.cleanup()

    def client(self) -> Client:
        return Client(self.port)

    def claimed(self) -> Client:
        c = self.client()
        c.ok("POST", "/api/claim", {"token": OWNER_TOKEN, "email": "Founder.One@example.test",
                                     "name": "Founder", "password": "fake-password-1"})
        c.refresh_csrf()
        return c

    def member(self, founder: Client, email="mem@example.test") -> Client:
        url = founder.ok("POST", "/api/invites", {"email": email, "name": None})["invite_url"]
        token = url.split("token=", 1)[1]
        m = self.client()
        m.ok("POST", "/api/invites/accept", {"token": token, "name": "Mem", "password": "fake-password-2"})
        m.refresh_csrf()
        return m


class DevConsoleTests(ConsoleTest):
    def test_health_static_and_headers(self):
        c = self.client()
        self.assertEqual(c.ok("GET", "/healthz"), {"ok": True})
        status, h, _, body = c.req("GET", "/agents/somewhere")
        self.assertEqual(status, 200)
        self.assertIn(b"console", body)
        self.assertEqual(h["cache-control"], "no-store")
        self.assertEqual(h["x-frame-options"], "DENY")
        self.assertIn("script-src 'self'", h["content-security-policy"])
        status, h, _, _ = c.req("GET", "/app.js")
        self.assertTrue(h["content-type"].startswith("text/javascript"))
        status, _, _, body = c.req("GET", "/../../etc/passwd")
        self.assertIn(b"console", body)
        self.assertEqual(c.req("GET", "/install.sh")[0], 404)
        self.assertEqual(c.req("GET", "/api/nothing")[0], 404)

    def test_claim_once_then_refused(self):
        c = self.client()
        self.assertEqual(c.ok("GET", "/api/state"), {"claimed": False, "signed_in": False, "org_set": False})
        status, _, err, _ = c.req("POST", "/api/claim", {"token": "wrong", "email": "a@example.test",
                                                         "name": "A", "password": "fake-password-1"})
        self.assertEqual((status, err["error"]), (403, "bad_token"))
        f = self.claimed()
        me = f.ok("GET", "/api/me")
        self.assertEqual((me["email"], me["role"], me["person"]), ("founder.one@example.test", "founder", "founder-one"))
        self.assertTrue(self.store.has_person("founder-one"))
        status, _, err, _ = self.client().req("POST", "/api/claim", {"token": OWNER_TOKEN, "email": "b@example.test",
                                                                     "name": "B", "password": "fake-password-1"})
        self.assertEqual((status, err["error"]), (409, "already_claimed"))
        self.assertEqual(f.ok("GET", "/api/state"), {"claimed": True, "signed_in": True, "org_set": False})
        db = Path(self.cfg.console_data) / "console.sqlite"
        self.assertEqual(db.stat().st_mode & 0o777, 0o600)
        self.assertNotIn(OWNER_TOKEN.encode(), db.read_bytes())

    def test_login_logout_and_csrf(self):
        f = self.claimed()
        self.assertEqual(f.req("POST", "/api/org", {"mode": "individual", "name": None, "founder": True},
                               headers={"x-licit-csrf": "nope"})[0], 403)
        f.csrf = None
        status, _, err, _ = f.req("POST", "/api/org", {"mode": "individual", "name": None, "founder": True})
        self.assertEqual((status, err["error"]), (403, "bad_csrf"))
        f.refresh_csrf()
        f.ok("POST", "/api/logout")
        self.assertEqual(f.req("GET", "/api/me")[0], 401)
        c = self.client()
        self.assertEqual(c.req("POST", "/api/login", {"email": "founder.one@example.test", "password": "wrong-pass"})[0], 401)
        c.ok("POST", "/api/login", {"email": "FOUNDER.ONE@example.test", "password": "fake-password-1"})
        self.assertEqual(c.ok("GET", "/api/me")["role"], "founder")

    def test_org_choice(self):
        f = self.claimed()
        status, _, err, _ = f.req("POST", "/api/org", {"mode": "team", "name": "Acme", "founder": False})
        self.assertEqual((status, err["error"], err["message"]), (403, "not_founder", "Ask your founder for an invite link."))
        f.ok("POST", "/api/org", {"mode": "team", "name": "Acme", "founder": True})
        self.assertEqual(f.ok("GET", "/api/me")["org"], {"mode": "team", "name": "Acme"})
        self.assertTrue(f.ok("GET", "/api/state")["org_set"])

    def test_invite_check_accept_and_member_limits(self):
        f = self.claimed()
        f.ok("POST", "/api/org", {"mode": "team", "name": "Acme", "founder": True})
        reply = f.ok("POST", "/api/invites", {"email": "mem@example.test", "name": "Mem"})
        self.assertFalse(reply["emailed"])
        self.assertTrue(reply["invite_url"].startswith(self.cfg.public_origin + "/#/join?token="))
        self.assertEqual(FakeIntake.sent_mail[0]["to"], "mem@example.test")
        token = reply["invite_url"].split("token=", 1)[1]
        self.assertEqual(f.ok("GET", "/api/invites/check?token=" + token),
                         {"valid": True, "email": "mem@example.test", "org": "Acme"})
        self.assertFalse(f.ok("GET", "/api/invites/check?token=bogus")["valid"])
        m = self.client()
        m.ok("POST", "/api/invites/accept", {"token": token, "name": "Mem", "password": "fake-password-2"})
        m.refresh_csrf()
        self.assertEqual(m.ok("GET", "/api/me")["role"], "member")
        self.assertEqual(self.client().req("POST", "/api/invites/accept",
                                           {"token": token, "name": "X", "password": "fake-password-3"})[0], 404)
        self.assertEqual(m.req("POST", "/api/invites", {"email": "x@example.test"})[0], 403)
        people = f.ok("GET", "/api/people")
        self.assertEqual(sorted(p["person"] for p in people["people"]), ["founder-one", "mem"])
        self.assertTrue(people["invites"][0]["accepted"])
        # activity: a member sees only their own
        self.store.receipt(person="founder-one", method="tools/call", outcome="allowed")
        self.store.receipt(person="mem", method="tools/list", outcome="allowed")
        items = m.ok("GET", "/api/activity?limit=50")["items"]
        self.assertTrue(items)
        self.assertEqual({i["person"] for i in items}, {"mem"})
        self.assertEqual(set(items[0]), {"time", "person", "agent", "command", "outcome"})
        everyone = {i["person"] for i in f.ok("GET", "/api/activity")["items"]}
        self.assertTrue({"mem", "founder-one"} <= everyone)
        # stop and lift a person
        self.assertEqual(m.req("POST", "/api/people/founder-one/stop")[0], 403)
        f.ok("POST", "/api/people/mem/stop")
        self.assertEqual({p["person"]: p["state"] for p in f.ok("GET", "/api/people")["people"]}["mem"], "stopped")
        f.ok("POST", "/api/people/mem/lift")
        self.assertEqual({p["person"]: p["state"] for p in f.ok("GET", "/api/people")["people"]}["mem"], "active")

    def test_tools_create_key_delete(self):
        f = self.claimed()
        m = self.member(f)
        f.ok("POST", "/api/tools", {"connector": "github", "name": "gh", "scope": "shared",
                                     "workspace": "acme", "resources": ["acme/app"]})
        self.assertEqual(FakeIntake.calls[-1], ("POST", "/connections",
                                                {"name": "gh", "connector": "github", "owner": None, "scope": "shared"}))
        self.assertIsNotNone(self.store.grant("mem", "gh"))
        self.assertIsNotNone(self.store.grant("founder-one", "gh"))
        self.assertEqual(m.req("POST", "/api/tools", {"connector": "github", "name": "gh2", "scope": "shared",
                                                      "workspace": "a", "resources": ["a/b"]})[0], 403)
        self.assertEqual(m.req("POST", "/api/tools/gh/key", {"value": FAKE_KEY})[0], 403)
        status, _, _, raw = f.req("POST", "/api/tools/gh/key", {"value": FAKE_KEY})
        self.assertEqual(status, 200)
        self.assertNotIn(FAKE_KEY.encode(), raw)
        self.assertEqual(FakeIntake.calls[-1], ("PUT", "/slots/gh", {"value": FAKE_KEY, "owner": None}))
        tools = f.ok("GET", "/api/tools")
        gh = [t for t in tools["tools"] if t["name"] == "gh"][0]
        self.assertEqual((gh["scope"], gh["key_set"], gh["granted"], gh["kind"]), ("shared", True, True, "connector"))
        self.assertEqual({a["connector"] for a in tools["available"]}, {"github", "linear", "mcp"})
        # a later joiner gets the shared tool too
        late = self.member(f, "late@example.test")
        self.assertIsNotNone(self.store.grant("late", "gh"))
        self.assertTrue([t for t in late.ok("GET", "/api/tools")["tools"] if t["name"] == "gh"][0]["granted"])
        # member private tool, invisible to others
        m.ok("POST", "/api/tools", {"connector": "linear", "name": "mylin", "scope": "private",
                                     "workspace": "w", "resources": ["TEAM"]})
        self.assertIsNotNone(self.store.grant("mem", "mylin"))
        self.assertNotIn("mylin", [t["name"] for t in f.ok("GET", "/api/tools")["tools"]])
        self.assertEqual(f.req("DELETE", "/api/tools/mylin")[0], 404)
        f.ok("DELETE", "/api/tools/gh")
        self.assertIsNone(self.store.grant("mem", "gh"))
        self.assertNotIn("gh", [t["name"] for t in f.ok("GET", "/api/tools")["tools"]])
        for client in (f, m):
            for path in ("/api/tools", "/api/me", "/api/activity", "/api/people"):
                self.assertNotIn(FAKE_KEY.encode(), client.req("GET", path)[3])
        self.assertNotIn(FAKE_KEY, self.logs.getvalue())
        self.assertNotIn(FAKE_KEY.encode(), (Path(self.cfg.console_data) / "console.sqlite").read_bytes())

    def test_connect_without_relay(self):
        f = self.claimed()
        status, _, err, _ = f.req("POST", "/api/tools/connect", {"target": "notion", "name": "notion", "scope": "private"})
        self.assertEqual((status, err["error"]), (409, "relay_unavailable"))

    def test_pairing_approve_and_agent_stop(self):
        f = self.claimed()
        m = self.member(f)
        _, code = devices.start_pairing(self.store, b"\x01" * 32, "laptop")
        pending = f.ok("GET", "/api/agents")["pending"]
        self.assertEqual(pending[0]["label"], "laptop")
        self.assertEqual(m.req("POST", "/api/pairings/approve", {"code": "0000-0000", "name": "cc"})[0], 400)
        m.ok("POST", "/api/pairings/approve", {"code": code, "name": "cc"})
        agents = m.ok("GET", "/api/agents")
        self.assertEqual([(a["person"], a["name"], a["state"]) for a in agents["agents"]], [("mem", "cc", "active")])
        self.assertTrue(agents["agents"][0]["created"])
        self.assertEqual(agents["pending"], [])
        self.assertEqual(f.ok("GET", "/api/agents")["agents"][0]["name"], "cc")
        self.assertEqual(f.ok("GET", "/api/people")["people"][1]["agents"], 1)
        m.ok("POST", "/api/agents/mem/cc/stop")
        self.assertEqual(m.ok("GET", "/api/agents")["agents"][0]["state"], "stopped")
        f.ok("POST", "/api/agents/mem/cc/lift")
        self.assertEqual(m.ok("GET", "/api/agents")["agents"][0]["state"], "active")
        self.assertEqual(m.req("POST", "/api/agents/founder-one/x/stop")[0], 403)
        self.assertEqual(f.ok("GET", "/api/install")["login_command"], f"licit login --url {self.cfg.public_origin}")

    def test_proxy_passes_bytes_and_headers(self):
        c = self.client()
        body = b'{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
        status, h, echo, _ = c.req("POST", "/mcp?x=1", raw=body,
                                   headers={"content-type": "application/json", "licit-device": "fake-dev",
                                            "licit-signature": "fake-sig", "mcp-protocol-version": "2025-06-18",
                                            "accept": "application/json, text/event-stream",
                                            "x-other": "dropped", "cookie": "licit_session=fake"})
        self.assertEqual(status, 201)
        self.assertEqual(h["content-type"], "application/x-echo")
        self.assertEqual(h["mcp-session-id"], "fake-session")
        self.assertEqual((echo["method"], echo["path"], echo["body"].encode()), ("POST", "/mcp?x=1", body))
        for k in ("licit-device", "licit-signature", "mcp-protocol-version", "accept", "content-type"):
            self.assertIn(k, echo["headers"])
        self.assertNotIn("x-other", echo["headers"])
        self.assertNotIn("cookie", echo["headers"])
        self.assertEqual(c.req("GET", "/pair/status")[2]["path"], "/pair/status")
        status, _, err, _ = c.req("GET", "/oauth/callback?state=s&code=c")
        self.assertEqual((status, err), (502, {"error": "unavailable"}))
        with socket.create_connection(("127.0.0.1", self.port), timeout=5) as s:
            s.sendall(b"POST /mcp HTTP/1.1\r\nHost: x\r\nContent-Length: 1048577\r\n\r\n")
            self.assertIn(b" 413 ", s.recv(200))


class AwsEdgeTests(ConsoleTest):
    mode = "aws"

    def test_edge_check(self):
        bare = self.client()
        self.assertEqual(bare.req("GET", "/healthz")[0], 200)
        status, _, _, raw = bare.req("GET", "/api/state")
        self.assertEqual((status, raw), (403, b""))
        self.assertEqual(Client(self.port, {"x-licit-edge": "wrong"}).req("POST", "/mcp", raw=b"{}")[0], 403)
        good = Client(self.port, {"x-licit-edge": "fake-edge-secret"})
        self.assertEqual(good.ok("GET", "/api/state")["claimed"], False)
        good.ok("POST", "/api/claim", {"token": OWNER_TOKEN, "email": "f@example.test",
                                        "name": "F", "password": "fake-password-1"})
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        conn.request("POST", "/api/login", body=json.dumps({"email": "f@example.test", "password": "fake-password-1"}),
                     headers={"x-licit-edge": "fake-edge-secret", "content-type": "application/json"})
        resp = conn.getresponse()
        resp.read()
        self.assertIn("Secure", resp.getheader("set-cookie"))
        conn.close()


if __name__ == "__main__":
    unittest.main()
