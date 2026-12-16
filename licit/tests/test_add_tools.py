"""The easier "add a tool" flow: directory search, any remote MCP server, allow, restarts.

Inferred · add-tools builder, 16 Dec 2026. Nothing here touches the internet: the
registry is a fake fetch, every MCP server is `fake_vendor.FakeVendorServer` on
127.0.0.1, and DNS answers come from a fake resolver where an address must look public
or private. Every key, secret and token is an obviously fake value made at run time.
"""

from __future__ import annotations

import contextlib
import dataclasses
import hashlib
import io
import json
import logging
import os
import select
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path
from typing import Any

from connectors.base import Grant
from licit import connect_routes
from licit.console.app import Console, ConsoleServer
from licit.console.directory import BUILTINS, Directory, map_server
from licit.link import SignedHttpLink
from licit.ports import AdmittedFrame, BrokerReply, private_connection_id
from licit.relay import AddressError, ConnectionCatalog, OAuthManager, RelayConnect, RelayEngine
from licit.relay.connect import check_owner_target
from licit.relay.mcp_client import check_key_headers
from licit.safe_file import init_key_file
from licit.signing import PrivateKey
from licit.store import LicitStore
from licit.tests import test_console as tc
from licit.tests.fake_vendor import FakeSafe, FakeVendorServer
from licit.v0config import dev_config

GATEWAY = Path(__file__).resolve().parents[2]
KEY_VALUE = "fake-api-key-" + os.urandom(12).hex()
CLIENT_ID = "fake-own-client-" + os.urandom(4).hex()
CLIENT_SECRET = "fake-own-secret-" + os.urandom(12).hex()
OWNER_TOKEN = "fake-owner-token-for-add-tools"

TOOLS = [
    {"name": "list_issues", "description": "List issues in a team.",
     "annotations": {"readOnlyHint": True},
     "inputSchema": {"type": "object", "properties": {"team": {"type": "string", "maxLength": 64}},
                     "required": ["team"]}},
    {"name": "create_issue", "description": "Create an issue.",
     "annotations": {"readOnlyHint": False},
     "inputSchema": {"type": "object", "properties": {"title": {"type": "string"}}}},
]


def _get(url: str) -> str:
    try:
        with urllib.request.urlopen(url, timeout=10) as resp:
            return resp.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.read().decode()


def _frame(person: str, conn: str, op: str, args: dict[str, Any]) -> AdmittedFrame:
    return AdmittedFrame(op_ref=uuid.uuid4().hex, principal=person, operation=op, arguments=args,
                         grant=Grant(principal=person, provider=conn, workspace=conn,
                                     resources=frozenset({"all"})),
                         grant_version=1)


# ------------------------------------------------------------------ directory


def _registry_reply(names: list[str], next_cursor: str | None = None) -> bytes:
    servers = []
    for n in names:
        if n == "io.example/local-only":
            servers.append({"server": {"name": n, "title": "Local Only", "description": "Runs here.",
                                       "version": "1.0.0",
                                       "packages": [{"registryType": "npm", "identifier": "x"}]}})
        elif n == "io.example/keyed":
            servers.append({"server": {
                "name": n, "title": "Eleven Sounds", "description": "Speech\nand sound.",
                "version": "2.0.0",
                "remotes": [
                    {"type": "sse", "url": "https://sse.keyed.example.test/sse"},
                    {"type": "streamable-http", "url": "https://mcp.keyed.example.test/mcp",
                     "headers": [{"name": "X-Api-Key", "description": "Your key",
                                  "isRequired": True, "isSecret": True}]},
                ]}})
        elif n == "io.example/sse-only":
            servers.append({"server": {"name": n, "description": "Old style.",
                                       "remotes": [{"type": "sse", "url": "https://sse.example.test/sse"}]}})
        elif n == "io.example/plain-http":
            servers.append({"server": {"name": n, "remotes": [
                {"type": "streamable-http", "url": "http://insecure.example.test/mcp"}]}})
        else:
            servers.append({"server": {"name": n, "title": n.title(), "description": "d",
                                       "remotes": [{"type": "streamable-http",
                                                    "url": f"https://{n}.example.test/mcp"}]}})
    meta: dict[str, Any] = {"count": len(servers)}
    if next_cursor:
        meta["nextCursor"] = next_cursor
    return json.dumps({"servers": servers, "metadata": meta}).encode()


class DirectoryMappingTest(unittest.TestCase):
    def test_mapping_rules(self) -> None:
        keyed = map_server(json.loads(_registry_reply(["io.example/keyed"]))["servers"][0])
        self.assertEqual(keyed, {
            "id": "io.example/keyed", "title": "Eleven Sounds", "description": "Speech and sound.",
            "kind": "remote", "url": "https://mcp.keyed.example.test/mcp",
            "host": "mcp.keyed.example.test", "official": False,
            "headers": [{"name": "X-Api-Key", "description": "Your key", "required": True, "secret": True}],
            "suggested_name": "elevensounds"})
        local = map_server(json.loads(_registry_reply(["io.example/local-only"]))["servers"][0])
        self.assertEqual((local["kind"], local["url"]), ("local", None))
        sse = map_server(json.loads(_registry_reply(["io.example/sse-only"]))["servers"][0])
        self.assertEqual((sse["kind"], sse["url"], sse["title"], sse["suggested_name"]),
                         ("remote", "https://sse.example.test/sse", "io.example/sse-only", "sseonly"))
        plain = map_server(json.loads(_registry_reply(["io.example/plain-http"]))["servers"][0])
        self.assertEqual(plain["kind"], "local")  # no https remote: Licit can't connect it
        self.assertIsNone(map_server({"server": {"title": "no name"}}))
        self.assertIsNone(map_server("junk"))


class DirectoryApiTest(tc.ConsoleTest):
    def setUp(self) -> None:
        super().setUp()
        self.now = 1_800_000_000.0
        self.fetches: list[str] = []
        self.fail = False

        def fetch(path: str) -> bytes:
            self.fetches.append(path)
            if self.fail:
                raise OSError("registry down")
            q = urllib.parse.parse_qs(urllib.parse.urlsplit(path).query)
            if q.get("cursor") == ["page2"]:
                return _registry_reply(["zeta"])
            return _registry_reply(["io.example/keyed", "io.example/local-only"], "page2")

        self.server.console.directory = Directory(fetch, clock=lambda: self.now)

    def test_directory_search_cache_and_errors(self) -> None:
        c = self.client()
        self.assertEqual(c.req("GET", "/api/directory?q=x")[0], 401)
        f = self.claimed()
        first = f.ok("GET", "/api/directory?q=")
        self.assertEqual([i["id"] for i in first["items"]],
                         ["builtin:github", "builtin:linear", "io.example/keyed", "io.example/local-only"])
        self.assertEqual(first["items"][0], dict(BUILTINS[0]))
        self.assertEqual((first["next"], first["source"]), ("page2", "registry.modelcontextprotocol.io"))
        self.assertNotIn("registry_error", first)
        q = urllib.parse.parse_qs(urllib.parse.urlsplit(self.fetches[0]).query)
        self.assertEqual(q, {"version": ["latest"], "limit": ["30"]})

        page2 = f.ok("GET", "/api/directory?q=&cursor=page2")
        self.assertEqual([i["id"] for i in page2["items"]], ["zeta"])  # no built-ins on later pages
        self.assertEqual(urllib.parse.parse_qs(urllib.parse.urlsplit(self.fetches[1]).query)["cursor"],
                         ["page2"])

        found = f.ok("GET", "/api/directory?q=sounds")
        self.assertEqual(urllib.parse.parse_qs(urllib.parse.urlsplit(self.fetches[2]).query)["search"],
                         ["sounds"])
        self.assertTrue(all(not i["id"].startswith("builtin:") for i in found["items"]))
        self.assertTrue(all(p.startswith("/v0/servers?") for p in self.fetches))

        # Cached for 10 minutes, then asked again.
        n = len(self.fetches)
        f.ok("GET", "/api/directory?q=sounds")
        self.assertEqual(len(self.fetches), n)
        self.now += 601
        f.ok("GET", "/api/directory?q=sounds")
        self.assertEqual(len(self.fetches), n + 1)

        # The registry is down: still 200, with the built-ins and a flag.
        self.fail = True
        down = f.ok("GET", "/api/directory?q=nothingcached")
        self.assertEqual(down, {"items": [], "next": None,
                                "source": "registry.modelcontextprotocol.io", "registry_error": True})
        down_empty = f.ok("GET", "/api/directory")
        self.assertEqual([i["id"] for i in down_empty["items"]], ["builtin:github", "builtin:linear"])
        self.assertTrue(down_empty["registry_error"])
        self.assertEqual(f.req("GET", "/api/directory?cursor=bad%20cursor")[0], 400)

    def test_install_names_the_redirect_address(self) -> None:
        f = self.claimed()
        inst = f.ok("GET", "/api/install")
        self.assertEqual(inst["oauth_redirect_uri"], self.cfg.public_origin + "/oauth/callback")

    def test_connect_refuses_bad_targets_before_anything_runs(self) -> None:
        f = self.claimed()
        for target in ("http://example.com/mcp", "https://10.0.0.1/mcp", "https://[::1]/mcp",
                       "https://user:pw@example.com/mcp", "https://localhost/mcp",
                       "https://example.com/mcp?key=abc", "ftp://example.com/x"):
            status, _, err, _ = f.req("POST", "/api/tools/connect",
                                      {"target": target, "name": "x", "scope": "private"})
            self.assertEqual((status, err["error"]), (400, "bad_target"), target)
        status, _, err, _ = f.req("POST", "/api/tools/connect",
                                  {"target": "io.example/local-only", "name": "x", "scope": "private"})
        self.assertEqual((status, err["error"]), (400, "runs_locally"))
        status, _, err, _ = f.req("POST", "/api/tools/connect",
                                  {"target": "builtin:github", "name": "x", "scope": "private"})
        self.assertEqual((status, err["error"]), (400, "use_key_tool"))
        for auth in ({"type": "magic"}, {"type": "headers", "headers": {"Host": "x"}},
                     {"type": "headers", "headers": {"X-Key": "a\r\nb"}},
                     {"type": "none", "extra": 1}, {"type": "oauth", "client_secret": "s"}):
            status, _, err, raw = f.req("POST", "/api/tools/connect",
                                        {"target": "https://mcp.example.test/mcp", "name": "x",
                                         "scope": "private", "auth": auth})
            self.assertEqual(status, 400, auth)
            self.assertNotIn(b"a\\r\\nb", raw)


# ------------------------------------------------------------------ relay unit tests


class OwnerAddedRulesTest(unittest.TestCase):
    def test_owner_added_read_only_is_offered_and_allow_all_offers_the_rest(self) -> None:
        listed_only = ConnectionCatalog("ext", TOOLS, listed=False)
        self.assertEqual(listed_only.offered_operations(), {})  # unchanged default
        mine = ConnectionCatalog("ext", TOOLS, listed=False, owner_added=True)
        self.assertEqual(set(mine.offered_operations()), {"ext_list_issues"})
        self.assertEqual([(h.tool, h.reason) for h in mine.held_tools()],
                         [("create_issue", "needs_approvals")])
        mine.set_allow("all")
        self.assertEqual(set(mine.offered_operations()), {"ext_list_issues", "ext_create_issue"})
        self.assertEqual(mine.held_tools(), [])
        mine.set_allow("read")
        self.assertEqual(set(mine.offered_operations()), {"ext_list_issues"})
        with self.assertRaises(ValueError):
            mine.set_allow("write")

    def test_key_headers_are_checked(self) -> None:
        self.assertEqual(check_key_headers({"X-Api-Key": " k "}), {"X-Api-Key": "k"})
        for bad in ({}, {"Host": "x"}, {"Content-Type": "x"}, {"Mcp-Method": "x"}, {"X": "a\nb"},
                    {"X": ""}, {"bad name": "x"}, {"X-A": "1", "x-a": "2"}, "x",
                    {f"X-{i}": "v" for i in range(9)}):
            with self.assertRaises(ValueError):
                check_key_headers(bad)

    def test_owner_target_must_be_public_https(self) -> None:
        public = lambda host, port: ["93.184.216.34"]  # noqa: E731
        self.assertEqual(check_owner_target("https://mcp.example.test/mcp/", resolver=public),
                         "https://mcp.example.test/mcp")
        for ip in ("10.1.2.3", "127.0.0.1", "169.254.169.254", "192.168.1.1", "100.64.0.1", "::1", "fe80::1"):
            with self.assertRaises(AddressError, msg=ip):
                check_owner_target("https://internal.example.test/mcp", resolver=lambda h, p, ip=ip: [ip])
        for url in ("http://mcp.example.test/mcp", "https://1.2.3.4/mcp", "https://u:p@mcp.example.test/mcp",
                    "https://mcp.example.test/mcp?key=1", "https://localhost/mcp", "mcp.example.test"):
            with self.assertRaises(AddressError, msg=url):
                check_owner_target(url, resolver=public)
        with self.assertRaises(AddressError):  # loopback http only in dev
            check_owner_target("http://127.0.0.1:9/mcp")
        self.assertEqual(check_owner_target("http://127.0.0.1:9/mcp", allow_loopback_http=True),
                         "http://127.0.0.1:9/mcp")


def _stack(records: Path | None, safe: FakeSafe | None = None, resolver: Any = None
           ) -> tuple[FakeSafe, RelayEngine]:
    safe = safe or FakeSafe()
    oauth = OAuthManager(safe=safe, safe_writer=safe, redirect_uri="http://127.0.0.1:1/oauth/callback",
                         allow_loopback_http=True, resolver=resolver)
    engine = RelayEngine(safe=safe, oauth=oauth, records_path=records, allow_loopback_http=True,
                         resolver=resolver)
    RelayConnect(safe=safe, safe_writer=safe, oauth=oauth, engine=engine, records_path=records,
                 allow_loopback_http=True, resolver=resolver)
    return safe, engine


class DirectConnectTest(unittest.TestCase):
    def test_header_key_server_connects_survives_restart_and_never_stores_the_key_in_records(self) -> None:
        with tempfile.TemporaryDirectory() as d, \
                FakeVendorServer(tools=TOOLS, api_key_header=("X-Api-Key", KEY_VALUE)) as srv:
            records = Path(d) / "relay-connections.json"
            safe, engine = _stack(records)
            reply = engine.control("connect_direct", "alice", {
                "target": srv.mcp_url, "name": "keyed", "private": False, "admin": True,
                "auth": {"type": "headers", "headers": {"X-Api-Key": KEY_VALUE}}})
            self.assertTrue(reply.ok, reply)
            self.assertEqual([op["name"] for op in reply.result["operations"]], ["keyed_list_issues"])
            self.assertEqual(reply.result["held"], [{"tool": "create_issue", "reason": "needs_approvals"}])
            self.assertNotIn(KEY_VALUE, json.dumps(reply.result))
            raw = records.read_bytes()
            self.assertNotIn(KEY_VALUE.encode(), raw)
            rec = json.loads(raw)["connections"][0]
            self.assertEqual((rec["auth"], rec["header_names"], rec["allow"], rec["owner_added"]),
                             ("headers", ["X-Api-Key"], "read", True))
            self.assertEqual(records.stat().st_mode & 0o777, 0o600)

            # A wrong key is refused at connect time and nothing is kept.
            bad = engine.control("connect_direct", "alice", {
                "target": srv.mcp_url, "name": "wrongkey", "private": False, "admin": True,
                "auth": {"type": "headers", "headers": {"X-Api-Key": "fake-wrong"}}})
            self.assertEqual(bad, BrokerReply.denied())
            self.assertFalse(safe.describe("relay-wrongkey").is_set)

            # A member (no admin flag) can't make a shared one.
            self.assertEqual(engine.control("connect_direct", "bob", {
                "target": srv.mcp_url, "name": "other", "private": False,
                "auth": {"type": "none"}}), BrokerReply.denied())

            # The relay restarts: a new engine on the same records and safe.
            _, engine2 = _stack(records, safe=safe)
            out = engine2.handle(_frame("alice", "keyed", "keyed_list_issues", {"team": "core"}))
            self.assertTrue(out.ok, out)
            self.assertEqual(srv.tool_calls[-1], ("list_issues", {"team": "core"}))
            self.assertFalse(engine2.handle(_frame("alice", "keyed", "keyed_create_issue", {})).ok)

            # allow: all is the owner's choice; it is kept over a restart too.
            self.assertEqual(engine2.control("set_allow", "bob", {"name": "keyed", "allow": "all"}),
                             BrokerReply.denied())
            self.assertTrue(engine2.control("set_allow", "alice",
                                            {"name": "keyed", "allow": "all", "admin": True}).ok)
            _, engine3 = _stack(records, safe=safe)
            self.assertTrue(engine3.handle(_frame("alice", "keyed", "keyed_create_issue",
                                                  {"title": "t"})).ok)
            self.assertEqual(engine3.describe()["connections"][0]["allow"], "all")

    def test_private_addresses_are_refused_before_any_request(self) -> None:
        with FakeVendorServer(tools=TOOLS, no_auth=True) as srv:
            def resolver(host: str, port: int) -> list[str]:
                return ["10.9.8.7"] if host == "internal.example.test" else ["93.184.216.34"]

            _, engine = _stack(None, resolver=resolver)
            for target in ("https://internal.example.test/mcp", "http://public.example.test/mcp",
                           "https://10.0.0.1/mcp", "https://u:p@public.example.test/mcp"):
                for action, extra in (("connect_direct", {"name": "x", "auth": {"type": "none"}}),
                                      ("begin_connect", {"name": "x", "any_url": True})):
                    r = engine.control(action, "alice", {"target": target, "private": True, **extra})
                    self.assertEqual(r, BrokerReply.invalid(), (action, target))
            self.assertEqual(srv.total_http_requests, 0)
            # Without the console's any_url flag (agents' `licit connect`) a free URL stays refused.
            r = engine.control("begin_connect", "alice", {"target": srv.mcp_url, "private": True})
            self.assertEqual(r, BrokerReply.invalid())
            self.assertEqual(srv.total_http_requests, 0)


# ------------------------------------------------------------------ end to end


class AddToolsEndToEndTest(unittest.TestCase):
    """Console -> connect routes -> relay subprocess -> fake vendors, all on 127.0.0.1."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.tmp = tempfile.TemporaryDirectory(prefix="licit-addtools-")
        home = Path(cls.tmp.name)
        for sub in ("front", "relay", "keys", "console", "broker"):
            (home / sub).mkdir(mode=0o700)
        tc.FakeIntake.calls, tc.FakeIntake.slots, tc.FakeIntake.sent_mail = [], {}, []
        cls.intake = tc.serve(tc.FakeIntake)
        cfg = dev_config(home, owner_token_sha256=hashlib.sha256(OWNER_TOKEN.encode()).hexdigest(),
                         console_port=tc.free_port())
        cls.cfg = dataclasses.replace(cfg, relay_port=0, oauth_port=tc.free_port(),
                                      intake_port=cls.intake.server_address[1])
        cls.key_vendor = FakeVendorServer(tools=TOOLS, api_key_header=("X-Api-Key", KEY_VALUE)).start()
        cls.open_vendor = FakeVendorServer(tools=TOOLS, no_auth=True).start()
        cls.oauth_vendor = FakeVendorServer(tools=TOOLS, cimd_supported=False).start()
        cls.oauth_vendor.register_pre_registered(
            CLIENT_ID, [cls.cfg.public_origin + "/oauth/callback"], client_cred=CLIENT_SECRET)

        init_key_file(cls.cfg.relay_key_file)
        cls.front_key = PrivateKey.generate()
        (home / "front" / "front.pub").write_text(cls.front_key.public_bytes().hex() + "\n")
        for tok_name, val in (("console.token", "fake-console-token-0123456789"),
                              ("intake.token", tc.INTAKE_TOKEN)):
            tok = home / "keys" / tok_name
            tok.write_text(val + "\n")
            os.chmod(tok, 0o600)
        cls.cfg_path = home / "config.json"
        cls.cfg_path.write_text(cls.cfg.to_json())
        cls.relay_err = b""
        cls._start_relay()

        cls.store = LicitStore(home / "front" / "front.sqlite")

        def refresh() -> None:
            connect_routes.store_relay_description(cls.store, cls.link)

        cls.log_buf = io.StringIO()
        cls.log_handler = logging.StreamHandler(cls.log_buf)
        logger = logging.getLogger("licit.connect")
        logger.addHandler(cls.log_handler)
        logger.setLevel(logging.DEBUG)
        cls.routes = connect_routes.start(cls.cfg, store=cls.store, relay_link=cls.link,
                                          refresh_relay=refresh)

        cls.console_err = io.StringIO()
        cls._redirect = contextlib.redirect_stderr(cls.console_err)
        cls._redirect.__enter__()
        static = home / "static"
        static.mkdir()
        (static / "index.html").write_text("<!doctype html><p>console</p>")
        cls.server = ConsoleServer(Console(cls.cfg, static_dir=static),
                                   ("127.0.0.1", cls.cfg.console_port))
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.bodies: list[bytes] = []

        cls.founder = cls._client()
        cls.founder.ok("POST", "/api/claim", {"token": OWNER_TOKEN, "email": "founder.one@example.test",
                                               "name": "Founder", "password": "fake-password-1"})
        cls.founder.refresh_csrf()
        cls.founder.ok("POST", "/api/org", {"mode": "team", "name": "Acme", "founder": True})
        cls.member = cls._invite("mem@example.test")
        cls.fp = cls.founder.ok("GET", "/api/me")["person"]
        cls.mp = cls.member.ok("GET", "/api/me")["person"]

    @classmethod
    def _client(cls) -> Any:
        bodies = cls.bodies

        class Recording(tc.Client):
            def req(self, *a: Any, **k: Any) -> Any:
                out = super().req(*a, **k)
                bodies.append(out[3])
                return out

        return Recording(cls.cfg.console_port)

    @classmethod
    def _invite(cls, email: str) -> Any:
        url = cls.founder.ok("POST", "/api/invites", {"email": email, "name": None})["invite_url"]
        c = cls._client()
        c.ok("POST", "/api/invites/accept", {"token": url.split("token=", 1)[1], "name": "M",
                                              "password": "fake-password-2"})
        c.refresh_csrf()
        return c

    @classmethod
    def _start_relay(cls) -> None:
        env = dict(os.environ, LICIT_CONFIG=str(cls.cfg_path), PYTHONPATH=str(GATEWAY))
        cls.relay_proc = subprocess.Popen([sys.executable, "-m", "licit.serve_relay"], cwd=str(GATEWAY),
                                          env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        assert cls.relay_proc.stderr is not None
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            ready, _, _ = select.select([cls.relay_proc.stderr], [], [], 0.2)
            if ready:
                line = cls.relay_proc.stderr.readline()
                cls.relay_err += line
                if line.startswith(b"{"):
                    port = int(json.loads(line)["port"])
                    cls.link = SignedHttpLink(f"http://127.0.0.1:{port}", cls.front_key,
                                              audience="relay", allow_plain_http=True)
                    return
            if cls.relay_proc.poll() is not None:
                break
        cls.relay_proc.kill()
        raise RuntimeError("relay did not start")

    @classmethod
    def _stop_relay(cls) -> None:
        cls.relay_proc.terminate()
        try:
            _, err = cls.relay_proc.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            cls.relay_proc.kill()
            _, err = cls.relay_proc.communicate()
        cls.relay_err += err or b""

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()
        cls.server.console.close()
        cls._redirect.__exit__(None, None, None)
        cls.routes.stop()
        cls._stop_relay()
        logging.getLogger("licit.connect").removeHandler(cls.log_handler)
        for v in (cls.key_vendor, cls.open_vendor, cls.oauth_vendor):
            v.close()
        cls.intake.shutdown()
        cls.intake.server_close()
        cls.store.close()
        cls.tmp.cleanup()

    def _tool(self, client: Any, tool_id: str) -> dict:
        return [t for t in client.ok("GET", "/api/tools")["tools"] if t["id"] == tool_id][0]

    def _ops(self, name: str) -> list[str]:
        return [op["name"] for c in self.link.describe()["connections"] if c["name"] == name
                for op in c["operations"]]

    def test_1_header_key_server_end_to_end(self) -> None:
        reply = self.founder.ok("POST", "/api/tools/connect", {
            "target": self.key_vendor.mcp_url, "name": "keyed", "scope": "shared",
            "auth": {"type": "headers", "headers": {"X-Api-Key": KEY_VALUE}}})
        self.assertEqual(reply, {"ok": True, "commands": 1, "held": 1})
        for client, person in ((self.founder, self.fp), (self.member, self.mp)):
            t = self._tool(client, "keyed")
            self.assertEqual((t["kind"], t["source"], t["allow"], t["commands"], t["held"],
                              t["scope"], t["granted"]),
                             ("mcp", "mcp", "read", 1, 1, "shared", True), person)
            self.assertIsNotNone(self.store.grant(person, "keyed"))
        out = self.link.call(_frame(self.mp, "keyed", "keyed_list_issues", {"team": "core"}))
        self.assertTrue(out.ok, out)
        self.assertEqual(self.key_vendor.tool_calls[-1], ("list_issues", {"team": "core"}))
        self.assertEqual(self.key_vendor.key_rejections, 0)
        # Someone who joins later gets the shared MCP tool too.
        late = self._invite("late@example.test")
        late_person = late.ok("GET", "/api/me")["person"]
        self.assertIsNotNone(self.store.grant(late_person, "keyed"))

    def test_2_allow_read_versus_all(self) -> None:
        status, _, err, _ = self.member.req("POST", "/api/tools/keyed/allow", {"allow": "all"})
        self.assertEqual((status, err["error"]), (403, "not_allowed"))
        self.assertEqual(self._ops("keyed"), ["keyed_list_issues"])
        self.assertFalse(self.link.call(_frame(self.fp, "keyed", "keyed_create_issue", {"title": "a"})).ok)

        self.assertEqual(self.founder.ok("POST", "/api/tools/keyed/allow", {"allow": "all"}), {"ok": True})
        self.assertEqual(sorted(self._ops("keyed")), ["keyed_create_issue", "keyed_list_issues"])
        t = self._tool(self.founder, "keyed")
        self.assertEqual((t["allow"], t["commands"], t["held"]), ("all", 2, 0))
        self.assertTrue(self.link.call(_frame(self.fp, "keyed", "keyed_create_issue", {"title": "a"})).ok)
        items = self.founder.ok("GET", "/api/activity")["items"]
        self.assertIn(("keyed", "allowed (allow_all)"), [(i["command"], i["outcome"]) for i in items])

        self.founder.ok("POST", "/api/tools/keyed/allow", {"allow": "read"})
        self.assertEqual(self._ops("keyed"), ["keyed_list_issues"])
        items = self.founder.ok("GET", "/api/activity")["items"]
        self.assertIn(("keyed", "allowed (allow_read)"), [(i["command"], i["outcome"]) for i in items])
        self.assertEqual(self.founder.req("POST", "/api/tools/keyed/allow", {"allow": "write"})[0], 400)

    def test_3_no_sign_in_server_private_with_allow_all(self) -> None:
        reply = self.member.ok("POST", "/api/tools/connect", {
            "target": self.open_vendor.mcp_url, "name": "notes", "scope": "private", "allow": "all",
            "auth": {"type": "none"}})
        self.assertEqual(reply, {"ok": True, "commands": 2, "held": 0})
        mid = private_connection_id("notes", self.mp)
        self.assertIsNotNone(self.store.grant(self.mp, mid))
        self.assertIsNone(self.store.grant(self.fp, mid))
        t = self._tool(self.member, mid)
        self.assertEqual((t["name"], t["allow"], t["scope"]), ("notes", "all", "private"))
        # The owner may change their own private tool; the founder can't even see it.
        self.assertEqual(self.member.ok("POST", "/api/tools/notes/allow", {"allow": "read"}), {"ok": True})
        self.assertEqual(self.founder.req("POST", f"/api/tools/{mid}/allow", {"allow": "all"})[0], 404)

    def test_4_bring_your_own_oauth_client(self) -> None:
        dcr_before = len(self.oauth_vendor.dcr_requests)
        reply = self.founder.ok("POST", "/api/tools/connect", {
            "target": self.oauth_vendor.mcp_url, "name": "own", "scope": "private",
            "auth": {"type": "oauth", "client_id": CLIENT_ID, "client_secret": CLIENT_SECRET}})
        url = reply["authorize_url"]
        q = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(url).query))
        self.assertEqual(q["client_id"], CLIENT_ID)
        self.assertEqual(q["redirect_uri"], self.cfg.public_origin + "/oauth/callback")
        code, state, iss = self.oauth_vendor.simulate_consent(url)
        page = _get(self.routes.url + "/oauth/callback?" + urllib.parse.urlencode(
            {"state": state, "code": code, "iss": iss}))
        self.assertIn("Connected. You can close this tab.", page)
        self.assertEqual(len(self.oauth_vendor.dcr_requests), dcr_before)  # never registered itself
        own = private_connection_id("own", self.fp)
        self.assertTrue(self.link.call(_frame(self.fp, own, f"{own}_list_issues", {"team": "x"})).ok)
        rec = [r for r in json.loads((Path(self.cfg.relay_data) / "relay-connections.json").read_text())
               ["connections"] if r["name"] == own][0]
        self.assertEqual((rec["client_id"], rec["auth"], rec["owner_added"]), (CLIENT_ID, "oauth", True))
        self.__class__.exchanges_after_sign_in = self.oauth_vendor.exchange_posts

    def test_5_restart_keeps_connections_working(self) -> None:
        self._stop_relay()
        self._start_relay()
        self.routes._link = self.link  # the routes talk to the new relay process
        names = {c["name"] for c in self.link.describe()["connections"]}
        own = private_connection_id("own", self.fp)
        self.assertTrue({"keyed", own, private_connection_id("notes", self.mp)} <= names)
        self.assertTrue(self.link.call(_frame(self.mp, "keyed", "keyed_list_issues", {"team": "r"})).ok)
        self.assertTrue(self.link.call(_frame(self.fp, own, f"{own}_list_issues", {"team": "r"})).ok)
        self.assertEqual(self.oauth_vendor.exchange_posts, self.exchanges_after_sign_in)  # no new sign-in
        self.assertEqual(self.founder.ok("POST", "/api/tools/keyed/allow", {"allow": "read"}), {"ok": True})

    def test_6_removing_a_shared_mcp_tool_revokes_every_grant(self) -> None:
        self.founder.ok("DELETE", "/api/tools/keyed")
        self.assertNotIn("keyed", {c["name"] for c in self.link.describe()["connections"]})
        for person in (self.fp, self.mp):
            self.assertIsNone(self.store.grant(person, "keyed"))
        self.assertFalse((Path(self.cfg.relay_data) / "safe" / "relay-keyed.sealed").exists())

    def test_7_agents_still_connect_listed_vendors_only(self) -> None:
        out = self.routes.connect(self.mp, self.open_vendor.mcp_url, "agentx", True)
        self.assertEqual(out["error"], "not_found")

    def test_9_no_key_or_secret_anywhere(self) -> None:
        secrets_list = [KEY_VALUE, CLIENT_SECRET]
        home = Path(self.tmp.name)
        files = [p for d in ("front", "console") for p in (home / d).rglob("*") if p.is_file()]
        files.append(home / "relay" / "relay-connections.json")
        files += [p for p in (home / "relay" / "safe").rglob("*") if p.is_file()]
        self.assertTrue(any(p.name == "console.sqlite" for p in files))
        self.assertTrue(any(p.name == "front.sqlite" for p in files))
        blobs = [p.read_bytes() for p in files] + self.bodies + [
            self.log_buf.getvalue().encode(), self.console_err.getvalue().encode(), self.relay_err,
            json.dumps(self.link.describe()).encode()]
        for s in secrets_list:
            for blob in blobs:
                self.assertNotIn(s.encode(), blob)


if __name__ == "__main__":
    unittest.main()


class OfficialMarkerTests(unittest.TestCase):
    def test_vendor_namespace_matches_host(self):
        from licit.console.directory import is_official
        self.assertTrue(is_official("io.elevenlabs/mcp", "api.us.elevenlabs.io"))
        self.assertTrue(is_official("com.notion/mcp", "mcp.notion.com"))
        self.assertFalse(is_official("io.github.mcp-dir/elevenlabs-mcp", "api.mcp.ai"))
        self.assertFalse(is_official("io.elevenlabs/mcp", "elevenlabs.io.evil.example"))
        self.assertFalse(is_official("io.elevenlabs/mcp", "notelevenlabs.io"))
        self.assertFalse(is_official("io.elevenlabs/mcp", None))
