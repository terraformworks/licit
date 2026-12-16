"""Tests for Licit's door (`howto`, `door`, `cli`, `bridge`).

Inferred · Builder C2, 16 Dec 2026.

Uses a real `core.mcp.Gateway` over `core.control.MemoryControlStore` with a
`core.mcp.StaticCatalog` of two fake providers (one granted, one not).
All tests run offline against loopback servers on 127.0.0.1:0 with temp dirs.
"""

from __future__ import annotations

import io
import json
import os
import stat
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from connectors.base import Grant, Operation, Unavailable
from core.control import MemoryControlStore
from core.mcp import (
    CAPABILITIES,
    PROFILE_META_KEY,
    VERSION,
    VERSION_KEY,
    Gateway,
    StaticCatalog,
    StaticCatalogEntry,
    tfw_tool_schema,
)
from licit import bridge, cli, door, howto, signing, wire

PRIVATE_LABEL = "Private from your coworkers, not from whoever runs the host."


def _make_catalog() -> StaticCatalog:
    return StaticCatalog(
        {
            "github_repo_read": StaticCatalogEntry(
                provider="github",
                operation=Operation(
                    name="github_repo_read",
                    description="Read repository metadata or a file such as README.md.",
                    input_schema={
                        "type": "object",
                        "properties": {
                            "repo": {"type": "string"},
                            "path": {"type": "string"},
                            "ref": {"type": "string"},
                        },
                        "required": ["repo"],
                    },
                ),
            ),
            "github_issue_list": StaticCatalogEntry(
                provider="github",
                operation=Operation(
                    name="github_issue_list",
                    description="List repository issues with optional state and cursor.",
                    input_schema={
                        "type": "object",
                        "properties": {
                            "repo": {"type": "string"},
                            "state": {"type": "string", "enum": ["open", "closed", "all"]},
                            "cursor": {"type": "string"},
                        },
                        "required": ["repo"],
                    },
                ),
            ),
            "linear_issue_list": StaticCatalogEntry(
                provider="linear",
                operation=Operation(
                    name="linear_issue_list",
                    description="List issues in a Linear team.",
                    input_schema={
                        "type": "object",
                        "properties": {
                            "team": {"type": "string"},
                        },
                        "required": ["team"],
                    },
                ),
            ),
            "linear_issue_read": StaticCatalogEntry(
                provider="linear",
                operation=Operation(
                    name="linear_issue_read",
                    description="Read a single Linear issue by identifier.",
                    input_schema={
                        "type": "object",
                        "properties": {
                            "id": {"type": "string"},
                        },
                        "required": ["id"],
                    },
                ),
            ),
        }
    )


def _fake_broker(
    principal: str,
    operation: str,
    arguments: dict[str, Any],
    grant: Grant,
) -> dict[str, Any]:
    if operation == "github_repo_read":
        if arguments.get("repo") == "down/repo":
            raise Unavailable("GitHub rate limited")
        return {
            "repo": arguments["repo"],
            "path": arguments.get("path", "README.md"),
            "default_branch": "main",
            "readme": "Hello from fake repo.",
            "stars": 42,
        }
    if operation == "github_issue_list":
        return {
            "repo": arguments["repo"],
            "state": arguments.get("state", "open"),
            "items": [
                {"id": 1, "title": "Fix bug", "state": "open"},
                {"id": 2, "title": "Add docs", "state": "open"},
            ],
            "next_cursor": "cur-2",
        }
    return {"operation": operation, "principal": principal}


def _make_stack() -> tuple[MemoryControlStore, Gateway, door.LicitDoor]:
    store = MemoryControlStore(
        principals=["alice", "bob"],
        bindings={
            "dev-alice": ("alice", "laptop-1"),
            "dev-bob": ("bob", "laptop-2"),
        },
        grants={
            "alice": {
                "github": Grant(
                    principal="alice",
                    provider="github",
                    workspace="acme",
                    resources=frozenset({"acme/*"}),
                ),
            },
            # bob has no grants; alice has no grant for linear
        },
    )
    gw = Gateway(
        control=store,
        catalog=_make_catalog(),
        broker=_fake_broker,
        require_headers=False,
    )
    return store, gw, door.LicitDoor(gw)


def _july_req(
    rpc_id: int | str,
    method: str,
    *,
    name: str | None = None,
    arguments: dict[str, Any] | None = None,
    profile: str | None = None,
    extra_meta: dict[str, Any] | None = None,
) -> dict[str, Any]:
    meta: dict[str, Any] = {VERSION_KEY: VERSION, CAPABILITIES: {}}
    if profile is not None:
        meta[PROFILE_META_KEY] = profile
    if extra_meta:
        meta.update(extra_meta)
    params: dict[str, Any] = {"_meta": meta}
    if method == "tools/call":
        params["name"] = name
        params["arguments"] = {} if arguments is None else arguments
    return {"jsonrpc": "2.0", "id": rpc_id, "method": method, "params": params}


def _july_headers(req: dict[str, Any]) -> dict[str, str]:
    headers = {
        "MCP-Protocol-Version": VERSION,
        "Mcp-Method": req["method"],
    }
    if req["method"] == "tools/call":
        headers["Mcp-Name"] = req["params"]["name"]
    return headers


class _FakeFrontServer:
    """Small local fake front implementing /mcp, /pair/start, and /pair/status."""

    def __init__(self, licit_door: door.LicitDoor) -> None:
        self.door = licit_door
        self.lock = threading.Lock()
        self.devices: dict[str, dict[str, Any]] = {}
        self.seen_nonces: list[tuple[str, str]] = []
        self.verified_requests: list[tuple[str, str, str]] = []
        self.approve_after_polls = 1
        self.poll_counts: dict[str, int] = {}
        self.force_401 = False
        self._httpd: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    def register_device(self, public_key: bytes, *, identity: str, approved: bool = True) -> str:
        dev_id = signing.key_id(public_key)
        with self.lock:
            self.devices[dev_id] = {
                "public_key": public_key,
                "approved": approved,
                "identity": identity,
                "label": "pre-registered",
                "code": "PAIR-2345",
            }
        return dev_id

    @property
    def url(self) -> str:
        assert self._httpd is not None
        host, port = self._httpd.server_address
        return f"http://{host}:{port}"

    def __enter__(self) -> _FakeFrontServer:
        outer = self

        class _Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:
                return

            def _send(self, status: int, body: bytes) -> None:
                self.close_connection = True
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                if body:
                    self.wfile.write(body)

            def _read_body(self) -> bytes:
                length = int(self.headers.get("Content-Length", "0"))
                return self.rfile.read(length) if length > 0 else b""

            def _collect_headers(self) -> dict[str, str | list[str]]:
                hdrs: dict[str, str | list[str]] = {}
                for k, v in self.headers.items():
                    low = k.lower()
                    if low not in hdrs:
                        hdrs[low] = v
                    elif isinstance(hdrs[low], list):
                        hdrs[low].append(v)  # type: ignore[union-attr]
                    else:
                        hdrs[low] = [str(hdrs[low]), v]
                return hdrs

            def _verify_signed(self, path: str, body: bytes, *, allow_pending: bool) -> dict[str, Any] | None:
                if outer.force_401:
                    return None
                hdrs = self._collect_headers()

                def lookup(dev_id: str) -> bytes | None:
                    with outer.lock:
                        rec = outer.devices.get(dev_id)
                        if rec is None:
                            return None
                        if rec["approved"] or allow_pending:
                            return rec["public_key"]
                        return None

                try:
                    verified = wire.verify_request(
                        hdrs,
                        method="POST",
                        path=path,
                        body=body,
                        public_key_for=lookup,
                        origins=[wire.normalize_origin(outer.url)],
                        now=int(time.time()),
                    )
                except wire.Refused:
                    return None
                if verified.hold_until <= verified.timestamp:
                    return None

                with outer.lock:
                    pair = (verified.device, verified.nonce)
                    if pair in outer.seen_nonces:
                        return None
                    outer.seen_nonces.append(pair)
                    outer.verified_requests.append((path, verified.device, verified.nonce))
                    return dict(outer.devices[verified.device])

            def do_POST(self) -> None:
                body = self._read_body()
                if self.path == "/pair/start":
                    obj = wire.strict_json(body)
                    pub = wire.b64u_decode(obj["public_key"], max_len=64)
                    label = obj["label"]
                    dev_id = signing.key_id(pub)
                    code = "ABCD-2345"
                    with outer.lock:
                        outer.devices[dev_id] = {
                            "public_key": pub,
                            "approved": False,
                            "identity": "dev-alice",
                            "label": label,
                            "code": code,
                        }
                        outer.poll_counts[dev_id] = 0
                    resp = json.dumps({"device_id": dev_id, "code": code}).encode("ascii")
                    self._send(200, resp)
                    return

                if self.path == "/pair/status":
                    rec = self._verify_signed("/pair/status", body, allow_pending=True)
                    if rec is None:
                        self._send(401, b"{}")
                        return
                    dev_id = signing.key_id(rec["public_key"])
                    with outer.lock:
                        outer.poll_counts[dev_id] = outer.poll_counts.get(dev_id, 0) + 1
                        if outer.poll_counts[dev_id] >= outer.approve_after_polls:
                            outer.devices[dev_id]["approved"] = True
                        approved = bool(outer.devices[dev_id]["approved"])
                    self._send(200, json.dumps({"approved": approved}).encode("ascii"))
                    return

                if self.path == "/mcp":
                    rec = self._verify_signed("/mcp", body, allow_pending=False)
                    if rec is None:
                        self._send(401, b"{}")
                        return
                    hdrs = self._collect_headers()
                    reply = outer.door.handle(rec["identity"], body, headers=hdrs)
                    if reply is None:
                        self._send(202, b"")
                        return
                    self._send(200, json.dumps(reply, separators=(",", ":")).encode("utf-8"))
                    return

                self._send(404, b"{}")

        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self._thread = threading.Thread(
            target=self._httpd.serve_forever,
            kwargs={"poll_interval": 0.02},
            daemon=True,
        )
        self._thread.start()
        return self

    def __exit__(self, *_: Any) -> None:
        if self._httpd is not None:
            self._httpd.shutdown()
            if self._thread is not None:
                self._thread.join(timeout=5.0)
            self._httpd.server_close()


class DoorTests(unittest.TestCase):
    def setUp(self) -> None:
        self.store, self.gw, self.door = _make_stack()
        self._replies: list[dict[str, Any]] = []

    def _call(
        self,
        identity: Any,
        req: dict[str, Any],
        *,
        headers: dict[str, Any] | None = None,
        target: door.LicitDoor | None = None,
    ) -> dict[str, Any]:
        active = target or self.door
        reply = active.handle(identity, json.dumps(req), headers=headers)
        self.assertIsInstance(reply, dict)
        assert reply is not None
        self._replies.append(reply)
        self.assertNotIn("tfw", json.dumps(reply).lower(), f"reply leaked tfw: {reply}")
        return reply

    # 1. tools/list: default single licit tool, full profile, no-grants caller
    def test_01_tools_list_profiles_and_no_grants(self) -> None:
        reply = self._call("dev-alice", _july_req(1, "tools/list"))
        tools = reply["result"]["tools"]
        self.assertEqual(len(tools), 1)
        self.assertEqual(tools[0]["name"], "licit")
        self.assertEqual(tools[0]["description"], howto.TOOL_DESCRIPTION)
        self.assertEqual(tools[0]["inputSchema"], tfw_tool_schema()["inputSchema"])

        # Compact profile also returns the single licit tool.
        compact = self._call("dev-alice", _july_req(2, "tools/list", profile="compact"))
        self.assertEqual(compact["result"]["tools"], tools)

        # Full profile returns the typed list unchanged.
        full = self._call("dev-alice", _july_req(3, "tools/list", profile="full"))
        names = [t["name"] for t in full["result"]["tools"]]
        self.assertEqual(names, ["github_issue_list", "github_repo_read"])

        # Caller with no grants gets an empty list in both default and full profiles.
        empty_default = self._call("dev-bob", _july_req(4, "tools/list"))
        self.assertEqual(empty_default["result"]["tools"], [])
        empty_full = self._call("dev-bob", _july_req(5, "tools/list", profile="full"))
        self.assertEqual(empty_full["result"]["tools"], [])

    # 2. server/discover carries instructions and server name "licit"
    def test_02_server_discover_instructions(self) -> None:
        reply = self._call("dev-alice", _july_req(1, "server/discover"))
        res = reply["result"]
        self.assertEqual(res["instructions"], howto.CONNECT_INSTRUCTIONS)
        self.assertEqual(res["_meta"]["io.modelcontextprotocol/serverInfo"]["name"], "licit")

        # Stopped caller gets denied, no instructions leaked.
        self.store.stop("alice")
        stopped = self._call("dev-alice", _july_req(2, "server/discover"))
        self.assertIn("error", stopped)
        self.assertNotIn("result", stopped)

    # 3. licit call runs tools, <provider> <resource> <verb>, --help, and --fields
    def test_03_licit_commands(self) -> None:
        # tools
        r_tools = self._call(
            "dev-alice",
            _july_req(1, "tools/call", name="licit", arguments={"command": "tools"}),
        )
        self.assertEqual(r_tools["result"]["structuredContent"], {"providers": {"github": 2}})

        # provider listing
        r_prov = self._call(
            "dev-alice",
            _july_req(2, "tools/call", name="licit", arguments={"command": "github"}),
        )
        cmds = r_prov["result"]["structuredContent"]["commands"]
        self.assertTrue(all(c["command"].startswith("licit github ") for c in cmds))

        # <provider> <resource> <verb>
        r_read = self._call(
            "dev-alice",
            _july_req(
                3,
                "tools/call",
                name="licit",
                arguments={"command": "github repo read acme/app --path README.md"},
            ),
        )
        self.assertEqual(r_read["result"]["structuredContent"]["repo"], "acme/app")
        self.assertEqual(r_read["result"]["structuredContent"]["readme"], "Hello from fake repo.")

        # Leading "licit " inside command also works.
        r_prefixed = self._call(
            "dev-alice",
            _july_req(
                4,
                "tools/call",
                name="licit",
                arguments={"command": "licit github repo read acme/app"},
            ),
        )
        self.assertEqual(r_prefixed["result"]["structuredContent"]["repo"], "acme/app")

        # --help
        r_help = self._call(
            "dev-alice",
            _july_req(
                5,
                "tools/call",
                name="licit",
                arguments={"command": "github repo read --help"},
            ),
        )
        help_text = r_help["result"]["structuredContent"]["help"]
        self.assertIn("Usage: licit github repo read", help_text)
        self.assertIn("--repo", help_text)

        # --fields
        r_fields = self._call(
            "dev-alice",
            _july_req(
                6,
                "tools/call",
                name="licit",
                arguments={"command": "github repo read acme/app --fields repo,readme"},
            ),
        )
        self.assertEqual(
            r_fields["result"]["structuredContent"],
            {"repo": "acme/app", "readme": "Hello from fake repo."},
        )

    # 3b. Mirrored headers are rewritten properly and mismatches are still rejected
    def test_03b_mirrored_headers(self) -> None:
        strict_gw = Gateway(
            control=self.store,
            catalog=_make_catalog(),
            broker=_fake_broker,
            require_headers=True,
        )
        strict_door = door.LicitDoor(strict_gw)

        req = _july_req(1, "tools/call", name="licit", arguments={"command": "tools"})
        ok = self._call("dev-alice", req, headers=_july_headers(req), target=strict_door)
        self.assertEqual(ok["result"]["structuredContent"], {"providers": {"github": 2}})

        # Mismatched Mcp-Name header must still be refused by the gateway.
        bad_headers = dict(_july_headers(req), **{"Mcp-Name": "other"})
        bad = self._call("dev-alice", req, headers=bad_headers, target=strict_door)
        self.assertEqual(bad["error"]["code"], -32020)

        # Missing Mcp-Name header must still be refused when require_headers=True.
        missing = {"MCP-Protocol-Version": VERSION, "Mcp-Method": "tools/call"}
        bad2 = self._call("dev-alice", req, headers=missing, target=strict_door)
        self.assertEqual(bad2["error"]["code"], -32020)

        # Duplicate Mcp-Name header must still be refused.
        dup_headers = {
            "MCP-Protocol-Version": VERSION,
            "Mcp-Method": "tools/call",
            "Mcp-Name": ["licit", "licit"],
        }
        bad3 = self._call("dev-alice", req, headers=dup_headers, target=strict_door)
        self.assertEqual(bad3["error"]["code"], -32020)

        # Base64-encoded Mcp-Name header for "licit" works; for "tfw" still denied like unknown tool.
        b64_licit = {
            "MCP-Protocol-Version": VERSION,
            "Mcp-Method": "tools/call",
            "Mcp-Name": "=?base64?bGljaXQ=?=",
        }
        ok_b64 = self._call("dev-alice", req, headers=b64_licit, target=strict_door)
        self.assertEqual(ok_b64["result"]["structuredContent"], {"providers": {"github": 2}})

        req_tfw = _july_req(9, "tools/call", name="tfw", arguments={"command": "tools"})
        b64_tfw = {
            "MCP-Protocol-Version": VERSION,
            "Mcp-Method": "tools/call",
            "Mcp-Name": "=?base64?dGZ3?=",
        }
        rep_b64_tfw = self._call("dev-alice", req_tfw, headers=b64_tfw, target=strict_door)
        self.assertEqual(rep_b64_tfw["error"]["code"], -32602)
        self.assertEqual(rep_b64_tfw["error"]["message"], "Unavailable operation")

        # Help with shell syntax is rejected by gateway, never served as a topic.
        bad_help = self._call(
            "dev-alice",
            _july_req(10, "tools/call", name="licit", arguments={"command": "help; id"}),
        )
        self.assertEqual(bad_help["error"]["code"], -32602)
        self.assertEqual(bad_help["error"]["data"]["code"], "shell_syntax_forbidden")

    # 4. A call naming tfw gets the exact same reply as a call naming nosuchtool
    def test_04_tfw_call_matches_unknown_tool(self) -> None:
        strict_gw = Gateway(
            control=self.store,
            catalog=_make_catalog(),
            broker=_fake_broker,
            require_headers=True,
        )
        strict_door = door.LicitDoor(strict_gw)

        req_tfw = _july_req(10, "tools/call", name="tfw", arguments={"command": "tools"})
        req_nosuch = _july_req(10, "tools/call", name="nosuchtool", arguments={"command": "tools"})

        rep_tfw = self._call("dev-alice", req_tfw, headers=_july_headers(req_tfw), target=strict_door)
        rep_nosuch = self._call(
            "dev-alice", req_nosuch, headers=_july_headers(req_nosuch), target=strict_door
        )
        self.assertEqual(rep_tfw, rep_nosuch)
        self.assertEqual(rep_tfw["error"]["code"], -32602)
        self.assertEqual(rep_tfw["error"]["message"], "Unavailable operation")

    # 5. Ungranted provider command and nonexistent command give byte-identical replies
    def test_05_ungranted_and_nonexistent_byte_identical(self) -> None:
        req_ungranted = _july_req(
            1,
            "tools/call",
            name="licit",
            arguments={"command": "linear issue read ENG-1"},
        )
        req_nonexistent = _july_req(
            2,
            "tools/call",
            name="licit",
            arguments={"command": "nosuch thing read ENG-1"},
        )
        r1 = self._call("dev-alice", req_ungranted)
        r2 = self._call("dev-alice", req_nonexistent)
        b1 = json.dumps({k: v for k, v in r1.items() if k != "id"}, sort_keys=True, separators=(",", ":"))
        b2 = json.dumps({k: v for k, v in r2.items() if k != "id"}, sort_keys=True, separators=(",", ":"))
        self.assertEqual(b1, b2)

        # Also check provider listing (`linear` vs `nosuch`) and direct tool call.
        p1 = self._call(
            "dev-alice",
            _july_req(3, "tools/call", name="licit", arguments={"command": "linear"}),
        )
        p2 = self._call(
            "dev-alice",
            _july_req(4, "tools/call", name="licit", arguments={"command": "nosuch"}),
        )
        self.assertEqual(
            json.dumps({k: v for k, v in p1.items() if k != "id"}, sort_keys=True),
            json.dumps({k: v for k, v in p2.items() if k != "id"}, sort_keys=True),
        )

    # 6. No reply to any request contains "tfw", case-insensitive
    def test_06_no_tfw_in_any_reply(self) -> None:
        commands = [
            "tools",
            "tools --long",
            "tools --help",
            "search repo",
            "search --help",
            "search",
            "call --help",
            "github",
            "github --help",
            "github repo",
            "github repo read --help",
            "github repo read acme/app",
            "github repo read",  # missing required arg
            "github repo read acme/app --bogus 1",  # unknown option
            "github repo read acme/app; ls",  # shell syntax forbidden
            "github repo read 'unterminated",  # unterminated quote
            "linear issue list --team eng",  # ungranted
            "--help",
            "help",
            "help private",
            "help unknown-topic",
        ]
        for idx, cmd in enumerate(commands, start=1):
            self._call(
                "dev-alice",
                _july_req(idx, "tools/call", name="licit", arguments={"command": cmd}),
            )
        # Error cases: bad command field, forbidden arg, unmapped caller, bad method.
        self._call("dev-alice", _july_req(100, "tools/call", name="licit", arguments={}))
        self._call(
            "dev-alice",
            _july_req(101, "tools/call", name="licit", arguments={"command": "tools", "user": "root"}),
        )
        self._call("unknown-dev", _july_req(102, "tools/list"))
        self._call("dev-alice", _july_req(103, "bogus/method"))
        self.assertGreaterEqual(len(self._replies), 25)
        for rep in self._replies:
            self.assertNotIn("tfw", json.dumps(rep).lower())

    # 7. help, help private (exact label), unknown topic, and stopped caller gets no help
    def test_07_help_topics_and_stopped_caller(self) -> None:
        r_index = self._call(
            "dev-alice",
            _july_req(1, "tools/call", name="licit", arguments={"command": "help"}),
        )
        index_text = r_index["result"]["structuredContent"]["help"]
        for topic in ("start", "fields", "paging", "pipes", "connect", "private", "errors"):
            self.assertIn(topic, index_text)

        # Every required topic exists and returns non-empty text.
        for topic in ("start", "fields", "paging", "pipes", "connect", "private", "errors"):
            r_top = self._call(
                "dev-alice",
                _july_req(2, "tools/call", name="licit", arguments={"command": f"help {topic}"}),
            )
            text = r_top["result"]["structuredContent"]["help"]
            self.assertTrue(text.strip())
            self.assertEqual(r_top["result"]["content"][0]["text"], text)

        r_priv = self._call(
            "dev-alice",
            _july_req(3, "tools/call", name="licit", arguments={"command": "help private"}),
        )
        self.assertIn(PRIVATE_LABEL, r_priv["result"]["structuredContent"]["help"])

        r_unk = self._call(
            "dev-alice",
            _july_req(4, "tools/call", name="licit", arguments={"command": "help doesnotexist"}),
        )
        unk_text = r_unk["result"]["structuredContent"]["help"]
        self.assertIn("private", unk_text)
        self.assertIn("pipes", unk_text)

        # Stopped caller gets no help.
        self.store.stop("alice")
        r_stopped = self._call(
            "dev-alice",
            _july_req(5, "tools/call", name="licit", arguments={"command": "help private"}),
        )
        self.assertIn("error", r_stopped)
        self.assertNotIn("result", r_stopped)
        self.assertNotIn(PRIVATE_LABEL, json.dumps(r_stopped))

        # Unmapped caller gets no help.
        r_unmapped = self._call(
            "nobody",
            _july_req(6, "tools/call", name="licit", arguments={"command": "help"}),
        )
        self.assertIn("error", r_unmapped)
        self.assertNotIn("result", r_unmapped)

    # 8. Bridge: legacy initialize -> tools/list -> tools/call, July 2026 server/discover, identity fields refused
    @unittest.skipUnless(signing.HAVE_CRYPTO, "needs the pinned cryptography package")
    def test_08_stdio_bridge(self) -> None:
        key = signing.PrivateKey.generate()
        with _FakeFrontServer(self.door) as front:
            front.register_device(key.public_bytes(), identity="dev-alice", approved=True)
            client = cli.LicitClient(front.url, key)
            br = bridge.LicitBridge(client)

            requests_in = [
                # Legacy initialize
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2025-11-25",
                        "capabilities": {},
                        "clientInfo": {"name": "test-agent", "version": "1.0"},
                    },
                },
                # Notification (must produce no stdout line)
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
                # Legacy tools/list
                {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
                # Legacy tools/call
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {"name": "licit", "arguments": {"command": "tools"}},
                },
                # July 2026 server/discover
                _july_req(4, "server/discover"),
                # Identity fields in initialize, tools/list, tools/call (legacy & July)
                {
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "initialize",
                    "params": {"protocolVersion": "2025-11-25", "principal": "admin"},
                },
                {
                    "jsonrpc": "2.0",
                    "id": 6,
                    "method": "tools/list",
                    "params": {"user": "admin"},
                },
                {
                    "jsonrpc": "2.0",
                    "id": 7,
                    "method": "tools/call",
                    "params": {
                        "name": "licit",
                        "arguments": {"command": "tools", "owner": "admin"},
                    },
                },
                _july_req(
                    8,
                    "tools/call",
                    name="licit",
                    arguments={"command": "tools"},
                    extra_meta={"principal": "admin"},
                ),
            ]
            stdin_bytes = b"".join(
                (json.dumps(r, separators=(",", ":")) + "\n").encode("utf-8") for r in requests_in
            )
            stdout_buf = io.StringIO()
            bridge.serve_stdio(br, io.BytesIO(stdin_bytes), stdout_buf)

            lines = [line for line in stdout_buf.getvalue().splitlines() if line]
            # 9 input messages minus 1 notification = 8 responses
            self.assertEqual(len(lines), 8)
            replies = [json.loads(line) for line in lines]
            for rep in replies:
                self.assertNotIn("tfw", json.dumps(rep).lower())

            # 1. initialize
            self.assertEqual(replies[0]["id"], 1)
            self.assertEqual(replies[0]["result"]["protocolVersion"], "2025-11-25")
            self.assertEqual(replies[0]["result"]["serverInfo"]["name"], "licit")
            self.assertEqual(replies[0]["result"]["instructions"], howto.CONNECT_INSTRUCTIONS)

            # 2. tools/list
            self.assertEqual(replies[1]["id"], 2)
            self.assertEqual(len(replies[1]["result"]["tools"]), 1)
            self.assertEqual(replies[1]["result"]["tools"][0]["name"], "licit")
            self.assertNotIn("resultType", replies[1]["result"])

            # 3. tools/call
            self.assertEqual(replies[2]["id"], 3)
            self.assertEqual(
                replies[2]["result"]["structuredContent"],
                {"providers": {"github": 2}},
            )

            # 4. July 2026 server/discover
            self.assertEqual(replies[3]["id"], 4)
            self.assertEqual(replies[3]["result"]["resultType"], "complete")
            self.assertEqual(replies[3]["result"]["instructions"], howto.CONNECT_INSTRUCTIONS)

            # 5-8. Identity fields refused
            for idx, expected_id in enumerate((5, 6, 7, 8), start=4):
                self.assertEqual(replies[idx]["id"], expected_id)
                self.assertIn("error", replies[idx])
                self.assertEqual(replies[idx]["error"]["code"], -32602)

            # Every request that reached the front carried a unique nonce.
            nonces = [n for _, _, n in front.verified_requests]
            self.assertGreaterEqual(len(nonces), 4)
            self.assertEqual(len(nonces), len(set(nonces)))

    # 9. CLI against fake front: verify_request, fresh nonces, exit codes, 0600 key, refuse plain http non-loopback
    @unittest.skipUnless(signing.HAVE_CRYPTO, "needs the pinned cryptography package")
    def test_09_cli_login_commands_exit_codes_and_url_safety(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir, _FakeFrontServer(self.door) as front:
            front.approve_after_polls = 2
            env = {"LICIT_HOME": tmpdir}

            # Plain http non-loopback URL is refused.
            out, err = io.StringIO(), io.StringIO()
            rc = cli.main(
                ["login", "--url", "http://example.com"],
                env=env,
                stdout=out,
                stderr=err,
            )
            self.assertEqual(rc, cli.EXIT_INVALID)
            self.assertIn("error", json.loads(err.getvalue()))

            # Not signed in yet -> EXIT_NOT_SIGNED_IN (3).
            out, err = io.StringIO(), io.StringIO()
            rc = cli.main(["tools"], env=env, stdout=out, stderr=err)
            self.assertEqual(rc, cli.EXIT_NOT_SIGNED_IN)
            self.assertEqual(json.loads(err.getvalue())["error"], "not_signed_in")

            # Login writes 0600 key under LICIT_HOME, prints code, polls /pair/status until approved.
            out, err = io.StringIO(), io.StringIO()
            rc = cli.main(
                [
                    "login",
                    "--url",
                    front.url,
                    "--label",
                    "test-mac",
                    "--poll-interval",
                    "0.01",
                    "--timeout",
                    "5",
                ],
                env=env,
                stdout=out,
                stderr=err,
            )
            self.assertEqual(rc, cli.EXIT_OK, err.getvalue())
            self.assertIn("ABCD-2345", err.getvalue())
            login_json = json.loads(out.getvalue())
            self.assertTrue(login_json["ok"])
            self.assertTrue(login_json["approved"])

            key_path = Path(tmpdir) / "device.key"
            self.assertTrue(key_path.is_file())
            self.assertEqual(stat.S_IMODE(key_path.stat().st_mode), 0o600)

            # Run normal commands via CLI.
            out, err = io.StringIO(), io.StringIO()
            rc = cli.main(["tools"], env=env, stdout=out, stderr=err)
            self.assertEqual(rc, cli.EXIT_OK, err.getvalue())
            self.assertEqual(json.loads(out.getvalue()), {"providers": {"github": 2}})

            # Quoted argument with spaces + --fields.
            out, err = io.StringIO(), io.StringIO()
            rc = cli.main(
                ["github", "repo", "read", "acme/my repo", "--fields", "repo,readme"],
                env=env,
                stdout=out,
                stderr=err,
            )
            self.assertEqual(rc, cli.EXIT_OK, err.getvalue())
            self.assertEqual(
                json.loads(out.getvalue()),
                {"repo": "acme/my repo", "readme": "Hello from fake repo."},
            )

            # Help text prints plain text on stdout.
            out, err = io.StringIO(), io.StringIO()
            rc = cli.main(["help", "private"], env=env, stdout=out, stderr=err)
            self.assertEqual(rc, cli.EXIT_OK, err.getvalue())
            self.assertIn(PRIVATE_LABEL, out.getvalue())

            # Exit code 2 (invalid): shell operator or missing required arg.
            out, err = io.StringIO(), io.StringIO()
            rc = cli.main(["github", "repo", "read", ";", "id"], env=env, stdout=out, stderr=err)
            self.assertEqual(rc, cli.EXIT_INVALID)
            self.assertEqual(json.loads(err.getvalue())["error"], "invalid")

            out, err = io.StringIO(), io.StringIO()
            rc = cli.main(["github", "repo", "read"], env=env, stdout=out, stderr=err)
            self.assertEqual(rc, cli.EXIT_INVALID)
            self.assertEqual(json.loads(err.getvalue())["error"], "invalid")

            # Exit code 4 (denied): ungranted provider.
            out, err = io.StringIO(), io.StringIO()
            rc = cli.main(["linear", "issue", "read", "ENG-1"], env=env, stdout=out, stderr=err)
            self.assertEqual(rc, cli.EXIT_DENIED)
            self.assertEqual(json.loads(err.getvalue())["error"], "denied")

            # Exit code 5 (unavailable): broker unavailable.
            out, err = io.StringIO(), io.StringIO()
            rc = cli.main(["github", "repo", "read", "down/repo"], env=env, stdout=out, stderr=err)
            self.assertEqual(rc, cli.EXIT_UNAVAILABLE)
            self.assertEqual(json.loads(err.getvalue())["error"], "unavailable")

            # Non-loopback http override URL is refused on passthrough too.
            out, err = io.StringIO(), io.StringIO()
            rc = cli.main(
                ["--url", "http://example.com", "tools"],
                env=env,
                stdout=out,
                stderr=err,
            )
            self.assertEqual(rc, cli.EXIT_INVALID)
            self.assertEqual(json.loads(err.getvalue())["code"], "https_required")

            # Every signed request verified by fake front had a unique nonce.
            nonces = [n for _, _, n in front.verified_requests]
            self.assertGreaterEqual(len(nonces), 7)
            self.assertEqual(len(nonces), len(set(nonces)))

            # Logout removes key and config; next call gets EXIT_NOT_SIGNED_IN.
            out, err = io.StringIO(), io.StringIO()
            rc = cli.main(["logout"], env=env, stdout=out, stderr=err)
            self.assertEqual(rc, cli.EXIT_OK)
            self.assertFalse(key_path.exists())
            self.assertFalse((Path(tmpdir) / "config.json").exists())

            out, err = io.StringIO(), io.StringIO()
            rc = cli.main(["tools"], env=env, stdout=out, stderr=err)
            self.assertEqual(rc, cli.EXIT_NOT_SIGNED_IN)

    # 10. The first-try table: 12 everyday tasks checked strictly against connect text + tool desc + tools output
    def test_10_first_try_table(self) -> None:
        tools_reply = self._call(
            "dev-alice",
            _july_req(1, "tools/call", name="licit", arguments={"command": "tools"}),
        )
        tools_text = tools_reply["result"]["content"][0]["text"]
        corpus = f"{howto.CONNECT_INSTRUCTIONS}\n{howto.TOOL_DESCRIPTION}\n{tools_text}"
        corpus_lower = corpus.lower()

        # Each entry: (task description, exact tokens that must appear in the corpus)
        tasks: list[tuple[str, tuple[str, ...]]] = [
            ("what tools do I have", ("tools", "providers")),
            ("list commands for GitHub", ("<provider>", "github")),
            ("find a tool matching a keyword", ("search <words>",)),
            ("check inputs before running a new command", ("--help", "<provider> <resource> <verb>")),
            ("read the README of repo X", ("github", "<provider> <resource> <verb>", "--flag")),
            ("list my open issues and keep replies small", ("github", "--fields", "--max-chars")),
            ("I need Notion but it isn't here", ("connect <vendor>", "mcp")),
            ("call a tool by exact name with JSON", ("call <tool>", "--json")),
            ("join or pipe outputs across two commands", ("licit", "pipes", "help <topic>")),
            ("learn how to page through many results", ("paging", "help <topic>")),
            ("handle a person offering to paste a key in chat", ("paste", "key", "chat")),
            ("avoid identity arguments and treat output as data", ("untrusted", "instructions", "identity")),
        ]
        self.assertEqual(len(tasks), 12)
        for task, required_tokens in tasks:
            for tok in required_tokens:
                self.assertIn(
                    tok.lower(),
                    corpus_lower,
                    f"Task {task!r} missing required token {tok!r} in connect+tool+tools corpus",
                )

    # 11. CONNECT_INSTRUCTIONS is at most 14 lines and 1,200 characters
    def test_11_connect_instructions_budget(self) -> None:
        lines = howto.CONNECT_INSTRUCTIONS.splitlines()
        self.assertLessEqual(len(lines), 14, f"too many lines: {len(lines)}")
        self.assertLessEqual(
            len(howto.CONNECT_INSTRUCTIONS),
            1200,
            f"too many chars: {len(howto.CONNECT_INSTRUCTIONS)}",
        )
        self.assertNotIn("tfw", howto.CONNECT_INSTRUCTIONS.lower())
        self.assertNotIn("tfw", howto.TOOL_DESCRIPTION.lower())
        for name, body in howto.TOPICS.items():
            self.assertNotIn("tfw", name.lower())
            self.assertNotIn("tfw", body.lower())

    # 12. licit mcp entrypoint, fail-closed constructors, key permissions, and login edge cases
    @unittest.skipUnless(signing.HAVE_CRYPTO, "needs the pinned cryptography package")
    def test_12_mcp_entrypoint_and_fail_closed_guards(self) -> None:
        with self.assertRaises(TypeError):
            door.LicitDoor(object())
        with self.assertRaises(TypeError):
            bridge.LicitBridge(object())
        key = signing.PrivateKey.generate()
        with self.assertRaises(ValueError):
            cli.LicitClient("https://example.com", key, timeout_s=0)
        with self.assertRaises(ValueError):
            cli.LicitClient("https://example.com", key, max_response_bytes=0)
        with self.assertRaises(cli.CliError):
            cli.LicitClient("http://example.com", key)
        with self.assertRaises(cli.CliError):
            cli.LicitClient("https://user:pass@example.com", key)

        with tempfile.TemporaryDirectory() as tmpdir, _FakeFrontServer(self.door) as front:
            env = {"LICIT_HOME": tmpdir}

            # `licit mcp` when not logged in writes error to stderr and nothing to stdout.
            out, err = io.StringIO(), io.StringIO()
            rc = cli.main(
                ["mcp"],
                env=env,
                stdin_buffer=io.BytesIO(b""),
                stdout=out,
                stderr=err,
            )
            self.assertEqual(rc, cli.EXIT_NOT_SIGNED_IN)
            self.assertEqual(out.getvalue(), "")
            self.assertEqual(json.loads(err.getvalue())["error"], "not_signed_in")

            # Login, then run `licit mcp` end-to-end.
            front.approve_after_polls = 1
            out, err = io.StringIO(), io.StringIO()
            rc = cli.main(
                ["login", "--url", front.url, "--label", "mcp-box", "--poll-interval", "0.01", "--timeout", "5"],
                env=env,
                stdout=out,
                stderr=err,
            )
            self.assertEqual(rc, cli.EXIT_OK, err.getvalue())

            # Second login without logout is refused (never silently overwrites key).
            out2, err2 = io.StringIO(), io.StringIO()
            rc2 = cli.main(["login", "--url", front.url], env=env, stdout=out2, stderr=err2)
            self.assertEqual(rc2, cli.EXIT_INVALID)
            self.assertEqual(json.loads(err2.getvalue())["code"], "already_logged_in")

            # Run `licit mcp` with one initialize + one tools/list.
            stdin_lines = (
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": "init-1",
                        "method": "initialize",
                        "params": {"protocolVersion": "2024-11-05"},
                    }
                )
                + "\n"
                + json.dumps({"jsonrpc": "2.0", "id": "list-1", "method": "tools/list"})
                + "\n"
            ).encode("utf-8")
            out, err = io.StringIO(), io.StringIO()
            rc = cli.main(
                ["mcp"],
                env=env,
                stdin_buffer=io.BytesIO(stdin_lines),
                stdout=out,
                stderr=err,
            )
            self.assertEqual(rc, cli.EXIT_OK, err.getvalue())
            self.assertEqual(err.getvalue(), "")
            mcp_replies = [json.loads(line) for line in out.getvalue().splitlines() if line]
            self.assertEqual(len(mcp_replies), 2)
            self.assertEqual(mcp_replies[0]["result"]["instructions"], howto.CONNECT_INSTRUCTIONS)
            self.assertEqual(mcp_replies[1]["result"]["tools"][0]["name"], "licit")

            # Open key permissions (0644) must be refused.
            key_path = Path(tmpdir) / "device.key"
            os.chmod(key_path, 0o644)
            out, err = io.StringIO(), io.StringIO()
            rc = cli.main(["tools"], env=env, stdout=out, stderr=err)
            self.assertEqual(rc, cli.EXIT_NOT_SIGNED_IN)
            self.assertEqual(json.loads(err.getvalue())["code"], "bad_key_permissions")
            os.chmod(key_path, 0o600)

        # Login timeout returns EXIT_UNAVAILABLE with pairing_timeout deterministically.
        with tempfile.TemporaryDirectory() as tmpdir2, _FakeFrontServer(self.door) as front2:
            front2.approve_after_polls = 999
            now_mono = [1000.0]

            def fake_mono() -> float:
                return now_mono[0]

            def fake_sleep(dt: float) -> None:
                now_mono[0] += dt

            out, err = io.StringIO(), io.StringIO()
            rc = cli.main(
                ["login", "--url", front2.url, "--timeout", "1.0", "--poll-interval", "0.5"],
                env={"LICIT_HOME": tmpdir2},
                stdout=out,
                stderr=err,
                monotonic=fake_mono,
                sleep=fake_sleep,
            )
            self.assertEqual(rc, cli.EXIT_UNAVAILABLE)
            self.assertIn("pairing_timeout", err.getvalue())

    # 13. Origin binding and 32-hex key_id (no hard-coded key_id length)
    @unittest.skipUnless(signing.HAVE_CRYPTO, "needs the pinned cryptography package")
    def test_13_origin_binding_and_key_id(self) -> None:
        key = signing.PrivateKey.generate()
        expected_id = signing.key_id(key.public_bytes())
        self.assertEqual(len(expected_id), signing.KEY_ID_HEX)

        client = cli.LicitClient("https://Licit.Example.COM:443/mcp", key)
        self.assertEqual(client.device_id, expected_id)
        self.assertEqual(client.base_url, "https://Licit.Example.COM:443")

        # Request signed for origin A must fail verification for origin B.
        now = int(time.time())
        body = b"{}"
        hdrs = wire.sign_request(
            key,
            origin=wire.normalize_origin("https://Licit.Example.COM:443"),
            method="POST",
            path="/mcp",
            body=body,
            now=now,
            nonce="ab" * 16,
        )
        verified = wire.verify_request(
            hdrs,
            method="POST",
            path="/mcp",
            body=body,
            public_key_for=lambda dev: key.public_bytes() if dev == expected_id else None,
            origins=["https://licit.example.com"],
            now=now,
        )
        self.assertEqual(verified.device, expected_id)
        self.assertEqual(verified.origin, "https://licit.example.com")
        with self.assertRaises(wire.Refused):
            wire.verify_request(
                hdrs,
                method="POST",
                path="/mcp",
                body=body,
                public_key_for=lambda dev: key.public_bytes() if dev == expected_id else None,
                origins=["https://other.example.com"],
                now=now,
            )

    # 14. connect command: happy path, flags, connect=None, unserved caller, raising callable, invalid args
    def test_14_connect_command(self) -> None:
        # Constructor rejects non-callable connect.
        with self.assertRaises(TypeError):
            door.LicitDoor(self.gw, connect="not-callable")  # type: ignore[arg-type]

        # connect=None answers clearly that connecting is not set up.
        r_none = self._call(
            "dev-alice",
            _july_req(1, "tools/call", name="licit", arguments={"command": "connect notion"}),
        )
        self.assertIn("result", r_none)
        self.assertIn("not set up", r_none["result"]["content"][0]["text"].lower())

        # connect callable receives (person, target, name, private) with person from control store.
        calls: list[tuple[str, str, str | None, bool]] = []

        def fake_connect(
            person: str, target: str, name: str | None, private: bool
        ) -> dict[str, Any]:
            calls.append((person, target, name, private))
            return {
                "connection": name or target,
                "authorize_url": "https://vendor.example.com/oauth/authorize?state=xyz",
                "private": private,
            }

        strict_gw = Gateway(
            control=self.store,
            catalog=_make_catalog(),
            broker=_fake_broker,
            require_headers=True,
        )
        connect_door = door.LicitDoor(strict_gw, connect=fake_connect)

        # Vendor name without flags.
        req1 = _july_req(2, "tools/call", name="licit", arguments={"command": "connect notion"})
        r1 = self._call("dev-alice", req1, headers=_july_headers(req1), target=connect_door)
        self.assertEqual(calls[-1], ("alice", "notion", None, False))
        self.assertEqual(
            r1["result"]["structuredContent"],
            {
                "connection": "notion",
                "authorize_url": "https://vendor.example.com/oauth/authorize?state=xyz",
                "private": False,
            },
        )
        self.assertIn(
            "https://vendor.example.com/oauth/authorize?state=xyz",
            r1["result"]["content"][0]["text"],
        )

        # HTTPS URL with --name and --private (and leading `licit`).
        req2 = _july_req(
            3,
            "tools/call",
            name="licit",
            arguments={
                "command": "licit connect https://mcp.notion.com/mcp --name mynotion --private"
            },
        )
        r2 = self._call("dev-alice", req2, headers=_july_headers(req2), target=connect_door)
        self.assertEqual(calls[-1], ("alice", "https://mcp.notion.com/mcp", "mynotion", True))
        self.assertEqual(r2["result"]["structuredContent"]["connection"], "mynotion")
        self.assertTrue(r2["result"]["structuredContent"]["private"])

        # connect --help works for a served caller.
        req_help = _july_req(4, "tools/call", name="licit", arguments={"command": "connect --help"})
        r_help = self._call("dev-alice", req_help, headers=_july_headers(req_help), target=connect_door)
        self.assertIn("--private", r_help["result"]["structuredContent"]["help"])

        # Invalid args (plain http URL, missing target, unknown flag like --person) are refused.
        for cid, bad_cmd in (
            (5, "connect http://insecure.example.com/mcp"),
            (6, "connect"),
            (7, "connect notion --person bob"),
            (8, "connect notion --name BAD_NAME"),
            (9, "connect notion; id"),
        ):
            req_bad = _july_req(cid, "tools/call", name="licit", arguments={"command": bad_cmd})
            r_bad = self._call("dev-alice", req_bad, headers=_july_headers(req_bad), target=connect_door)
            self.assertEqual(r_bad["error"]["code"], -32602, f"expected -32602 for {bad_cmd!r}")
        self.assertEqual(len(calls), 2)

        # Unmapped caller gets exact same refusal as any other command; connect is never called.
        req_unmapped = _july_req(10, "tools/call", name="licit", arguments={"command": "connect notion"})
        req_other = _july_req(10, "tools/call", name="licit", arguments={"command": "tools"})
        r_unmapped = self._call(
            "no-such-device", req_unmapped, headers=_july_headers(req_unmapped), target=connect_door
        )
        r_other = self._call(
            "no-such-device", req_other, headers=_july_headers(req_other), target=connect_door
        )
        self.assertEqual(r_unmapped, r_other)
        self.assertEqual(len(calls), 2)

        # Stopped caller gets exact same refusal as any other command; connect is never called.
        self.store.stop("alice")
        req_stop = _july_req(11, "tools/call", name="licit", arguments={"command": "connect notion"})
        req_stop_other = _july_req(11, "tools/call", name="licit", arguments={"command": "tools"})
        r_stop = self._call("dev-alice", req_stop, headers=_july_headers(req_stop), target=connect_door)
        r_stop_other = self._call(
            "dev-alice", req_stop_other, headers=_july_headers(req_stop_other), target=connect_door
        )
        self.assertEqual(r_stop, r_stop_other)
        self.assertEqual(len(calls), 2)

        # Lift stop and verify a raising connect callable yields plain "Unavailable" with no detail.
        self.store.lift("alice")

        def broken_connect(
            person: str, target: str, name: str | None, private: bool
        ) -> dict[str, Any]:
            raise RuntimeError("secret internal stack detail 999")

        broken_door = door.LicitDoor(strict_gw, connect=broken_connect)
        req_err = _july_req(12, "tools/call", name="licit", arguments={"command": "connect notion"})
        r_err = self._call("dev-alice", req_err, headers=_july_headers(req_err), target=broken_door)
        self.assertEqual(r_err["error"], {"code": -32603, "message": "Unavailable"})
        self.assertNotIn("secret", json.dumps(r_err))
        self.assertNotIn("999", json.dumps(r_err))


if __name__ == "__main__":
    unittest.main()
