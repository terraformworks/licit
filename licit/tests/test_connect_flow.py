"""End-to-end connect flow for Licit v0: console -> connect routes -> relay -> fake vendor.

The relay runs as a real subprocess (`python -m licit.serve_relay`, dev config).
The connect routes and the fake vendor run in this process on 127.0.0.1.
Each part has its own temp folder. The fake vendor counts as listed through
`<relay_data>/vendors.local.json`.
"""

from __future__ import annotations

import dataclasses
import io
import json
import logging
import os
import select
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from licit import connect_routes, serve_relay
from licit.link import SignedHttpLink
from licit.safe_file import init_key_file
from licit.signing import PrivateKey
from licit.store import LicitStore
from licit.tests.fake_vendor import FakeVendorServer
from licit.v0config import dev_config

GATEWAY = Path(__file__).resolve().parents[2]
CONSOLE_TOKEN = "console-token-obviously-fake-0123456789"
ACCESS_VALUE = "acc-obviously-fake-" + os.urandom(8).hex()

TOOLS = [
    {
        "name": "list_issues",
        "description": "List issues in a team.",
        "annotations": {"readOnlyHint": True},
        "inputSchema": {
            "type": "object",
            "properties": {"team": {"type": "string", "maxLength": 64}},
            "required": ["team"],
        },
    },
    {
        "name": "create_issue",
        "description": "Create an issue.",
        "annotations": {"readOnlyHint": False},
        "inputSchema": {"type": "object", "properties": {"title": {"type": "string"}}},
    },
]


def _http(method: str, url: str, *, body: Any = None, headers: dict[str, str] | None = None
          ) -> tuple[int, bytes]:
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method, headers=dict(headers or {}))
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()


class ConnectFlowTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.tmp = tempfile.TemporaryDirectory(prefix="licit-connect-")
        home = Path(cls.tmp.name)
        for sub in ("front", "relay", "keys", "console", "broker"):
            (home / sub).mkdir(mode=0o700)
        cfg = dev_config(home)
        cls.cfg = dataclasses.replace(cfg, relay_port=0, oauth_port=0)

        cls.vendor = FakeVendorServer(tools=TOOLS, cimd_supported=False,
                                      initial_access_value=ACCESS_VALUE).start()

        # Files `licit.serve init` would make (that builder owns init; these are stand-ins).
        init_key_file(cls.cfg.relay_key_file)
        cls.front_key = PrivateKey.generate()
        (home / "front" / "front.pub").write_text(cls.front_key.public_bytes().hex() + "\n")
        tok = Path(cls.cfg.console_token_file)
        tok.write_text(CONSOLE_TOKEN + "\n")
        os.chmod(tok, 0o600)
        (home / "relay" / "vendors.local.json").write_text(json.dumps({
            "version": 1,
            "vendors": [{"name": "fakevendor", "domain": "127.0.0.1",
                         "mcp_url": cls.vendor.mcp_url}],
        }))
        cfg_path = home / "config.json"
        cfg_path.write_text(cls.cfg.to_json())

        env = dict(os.environ, LICIT_CONFIG=str(cfg_path), PYTHONPATH=str(GATEWAY))
        cls.relay_proc = subprocess.Popen(
            [sys.executable, "-m", "licit.serve_relay"], cwd=str(GATEWAY), env=env,
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
        )
        cls.relay_port = cls._wait_for_relay_port()

        cls.store = LicitStore(home / "front" / "front.sqlite")
        cls.store.add_person("alice")
        cls.store.add_person("bob")
        cls.link = SignedHttpLink(f"http://127.0.0.1:{cls.relay_port}", cls.front_key,
                                  audience="relay", allow_plain_http=True)

        def refresh() -> None:
            connect_routes.store_relay_description(cls.store, cls.link)

        cls.log_buf = io.StringIO()
        cls.log_handler = logging.StreamHandler(cls.log_buf)
        logger = logging.getLogger("licit.connect")
        logger.addHandler(cls.log_handler)
        logger.setLevel(logging.DEBUG)

        cls.routes = connect_routes.start(cls.cfg, store=cls.store, relay_link=cls.link,
                                          refresh_relay=refresh)
        cls.bodies: list[bytes] = []

    @classmethod
    def _wait_for_relay_port(cls) -> int:
        assert cls.relay_proc.stderr is not None
        deadline = time.monotonic() + 10
        buf = b""
        while time.monotonic() < deadline:
            ready, _, _ = select.select([cls.relay_proc.stderr], [], [], 0.2)
            if ready:
                line = cls.relay_proc.stderr.readline()
                buf += line
                if line.startswith(b"{"):
                    info = json.loads(line)
                    cls.relay_first_lines = buf
                    return int(info["port"])
            if cls.relay_proc.poll() is not None:
                break
        cls.relay_proc.kill()
        raise RuntimeError("relay did not start: " + buf.decode(errors="replace"))

    @classmethod
    def tearDownClass(cls) -> None:
        cls.routes.stop()
        cls.relay_proc.terminate()
        try:
            _, err = cls.relay_proc.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            cls.relay_proc.kill()
            _, err = cls.relay_proc.communicate()
        cls.relay_stderr = cls.relay_first_lines + (err or b"")
        logging.getLogger("licit.connect").removeHandler(cls.log_handler)
        cls.vendor.close()
        cls.tmp.cleanup()

    # ------------------------------------------------------------ helpers

    def _begin(self, body: dict[str, Any], token: str | None = CONSOLE_TOKEN) -> tuple[int, dict]:
        headers = {connect_routes.CONSOLE_HEADER: token} if token is not None else {}
        status, raw = _http("POST", self.routes.url + "/internal/connect", body=body,
                            headers=headers)
        self.bodies.append(raw)
        return status, (json.loads(raw) if raw else {})

    def _callback(self, query: dict[str, str]) -> tuple[int, str]:
        url = self.routes.url + "/oauth/callback?" + urllib.parse.urlencode(query)
        status, raw = _http("GET", url)
        self.bodies.append(raw)
        return status, raw.decode()

    def _connect(self, person: str, name: str, private: bool) -> tuple[int, str, str]:
        status, reply = self._begin({"person": person, "target": "fakevendor",
                                     "name": name, "private": private})
        self.assertEqual(status, 200, reply)
        code, state, iss = self.vendor.simulate_consent(reply["authorize_url"])
        self.assertTrue(reply["authorize_url"].startswith(self.vendor.issuer + "/authorize?"))
        page_status, page = self._callback({"state": state, "code": code, "iss": iss})
        self.last_state = state
        return page_status, page, code

    # ------------------------------------------------------------ tests

    def test_1_private_connect_end_to_end(self) -> None:
        status, page, code = self._connect("alice", "demo", True)
        self.assertEqual(status, 200)
        self.assertIn("Connected. You can close this tab.", page)
        self.assertNotIn(code, page)

        desc = self.link.describe()
        demo = [c for c in desc["connections"] if c["name"] == "demo"]
        self.assertEqual(len(demo), 1)
        self.assertEqual(demo[0]["owner"], "alice")
        self.assertTrue(demo[0]["listed"])
        self.assertTrue(demo[0]["slot_set"])
        op_names = [op["name"] for op in demo[0]["operations"]]
        self.assertTrue(any("list_issues" in n for n in op_names), op_names)
        self.assertFalse(any("create_issue" in n for n in op_names), op_names)

        self.assertIn("demo", {c["name"] for c in self.store.connections_visible_to("alice")})
        self.assertNotIn("demo", {c["name"] for c in self.store.connections_visible_to("bob")})
        self.assertIsNotNone(self.store.grant("alice", "demo"))
        self.assertIsNone(self.store.grant("bob", "demo"))

        # The same callback twice does not work.
        st2, page2 = self._callback({"state": self.last_state, "code": code})
        self.assertEqual(st2, 400)
        self.assertIn("That link didn't work. Run connect again.", page2)
        self.__class__.used_code = code

    def test_2_shared_connect_waits_for_admin(self) -> None:
        status, page, code = self._connect("alice", "team", False)
        self.assertEqual(status, 200)
        self.assertIn("An admin now chooses who gets it.", page)
        shared = {c["name"]: c for c in self.store.connections_visible_to("bob")}
        self.assertIn("team", shared)
        self.assertIsNone(shared["team"]["owner"])
        self.assertIsNone(self.store.grant("alice", "team"))
        self.assertIsNone(self.store.grant("bob", "team"))
        self.__class__.used_code2 = code

    def test_3_console_token_is_required(self) -> None:
        body = {"person": "alice", "target": "fakevendor", "name": "other", "private": True}
        self.assertEqual(self._begin(body, token="wrong-token-fake")[0], 403)
        self.assertEqual(self._begin(body, token=None)[0], 403)
        self.assertEqual(self._begin(body, token=CONSOLE_TOKEN + "x")[0], 403)

    def test_4_refusals(self) -> None:
        st, reply = self._begin({"person": "alice", "target": "no-such-vendor-here",
                                 "name": "nope", "private": True})
        self.assertEqual(st, 400)
        self.assertEqual(reply["error"], "not_found")
        st, reply = self._begin({"person": "mallory", "target": "fakevendor",
                                 "name": "nope", "private": True})
        self.assertEqual(st, 400)
        st, page = self._callback({"state": "made-up", "code": "fake-code-123"})
        self.assertEqual(st, 400)
        self.assertNotIn("fake-code-123", page)
        st, page = self._callback({"state": "a" * 600, "code": "c"})
        self.assertEqual(st, 400)
        self.assertEqual(_http("GET", self.routes.url + "/oauth/client.json")[0], 404)  # dev: http
        self.assertEqual(_http("GET", self.routes.url + "/anything")[0], 404)
        # The door hook returns a dict, never raises.
        out = self.routes.connect("alice", "no-such-vendor-here", None, False)
        self.assertEqual(out["error"], "not_found")

    def test_5_local_vendor_list_rules(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "v.json"
            p.write_text(json.dumps({"version": 1, "vendors": [
                {"name": "mine", "domain": "127.0.0.1", "mcp_url": "http://127.0.0.1:9/mcp"}]}))
            self.assertEqual(len(serve_relay.load_local_vendors(p, allow_loopback_http=True)), 1)
            with self.assertRaises(serve_relay.RelaySettingsError):
                serve_relay.load_local_vendors(p, allow_loopback_http=False)
            p.write_text(json.dumps({"version": 1, "vendors": [
                {"name": "mine", "domain": "example.com", "mcp_url": "https://evil.test/mcp"}]}))
            with self.assertRaises(serve_relay.RelaySettingsError):
                serve_relay.load_local_vendors(p, allow_loopback_http=False)
            self.assertEqual(serve_relay.load_local_vendors(Path(d) / "none.json",
                                                            allow_loopback_http=False), [])
        bad = dataclasses.replace(self.cfg, relay_key_file=str(Path(self.cfg.relay_data) / "k"))
        with self.assertRaisesRegex(serve_relay.RelaySettingsError, "relay_key_file"):
            serve_relay.check_settings(bad)

    @classmethod
    def _secrets_seen(cls) -> list[str]:
        out = [ACCESS_VALUE]
        out.extend(getattr(cls, n) for n in ("used_code", "used_code2") if hasattr(cls, n))
        with cls.vendor._lock:
            out.extend(cls.vendor._valid_refresh)
        return out

    def test_6_no_secret_in_replies_or_logs(self) -> None:
        secrets_list = self._secrets_seen()
        self.assertGreaterEqual(len(secrets_list), 2)
        logs = self.log_buf.getvalue()
        desc = json.dumps(self.link.describe())
        front_db = (Path(self.tmp.name) / "front" / "front.sqlite").read_bytes()
        for s in secrets_list:
            for body in self.bodies:
                self.assertNotIn(s.encode(), body)
            self.assertNotIn(s, logs)
            self.assertNotIn(s, desc)
            self.assertNotIn(s.encode(), front_db)
        self.assertIn("connect finished", logs)


class RelayStderrTest(unittest.TestCase):
    """Runs after ConnectFlowTest (alphabetical by module order is not guaranteed; guard)."""

    def test_relay_stderr_has_no_secret(self) -> None:
        err = getattr(ConnectFlowTest, "relay_stderr", None)
        if err is None:
            self.skipTest("relay not stopped yet")
        self.assertNotIn(ACCESS_VALUE.encode(), err)
        self.assertIn(b"stopped", err)


if __name__ == "__main__":
    unittest.main()
