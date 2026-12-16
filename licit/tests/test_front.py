"""Tests for the Licit front: store, devices, HTTP front, and admin CLI."""

from __future__ import annotations

import http.client
import io
import json
import os
import sqlite3
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

from connectors.base import Denied, Grant
from core.mcp import Gateway
from licit import admin, devices, ports, wire
from licit.devices import (
    DeviceVerifier,
    PairingError,
    PairingFull,
    PairingInvalidCode,
    PairingLocked,
)
from licit.front import FrontApp
from licit.glue import AdmissionRecorder, RoutingBrokerLink, broker_callable
from licit.ports import AdmittedFrame, BrokerReply, Caller, Request
from licit.signing import HAVE_CRYPTO, KEY_ID_HEX, PrivateKey, key_id
from licit.store import LicitStore
from trial.gateway import CAPABILITIES, VERSION, VERSION_KEY

BASE_TIME = 1_797_400_000.0


class _FakeClock:
    def __init__(self, start: float = BASE_TIME) -> None:
        self.now = float(start)

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class _FakeBrokerLink:
    def __init__(self, handler: Any | None = None) -> None:
        self.frames: list[AdmittedFrame] = []
        self._handler = handler

    def call(self, frame: AdmittedFrame) -> BrokerReply:
        self.frames.append(frame)
        if self._handler is not None:
            return self._handler(frame)
        return BrokerReply(
            ok=True,
            result={
                "operation": frame.operation,
                "provider": frame.grant.provider,
                "principal": frame.principal,
                "echo": frame.arguments.get("repo") or frame.arguments.get("issue") or "ok",
            },
        )


def _github_description(owner: str | None = None, name: str = "github") -> dict[str, Any]:
    return {
        "name": name,
        "connector": "github",
        "owner": owner,
        "slot_set": True,
        "operations": [
            {
                "name": f"{name}_repo_read",
                "description": "Read repository metadata.",
                "input_schema": {
                    "type": "object",
                    "properties": {"repo": {"type": "string", "minLength": 1}},
                    "required": ["repo"],
                    "additionalProperties": False,
                },
                "requires_any": None,
            }
        ],
    }


def _linear_description(owner: str | None = None, name: str = "linearb") -> dict[str, Any]:
    return {
        "name": name,
        "connector": "linear",
        "owner": owner,
        "slot_set": True,
        "operations": [
            {
                "name": f"{name}_issue_read",
                "description": "Read an issue.",
                "input_schema": {
                    "type": "object",
                    "properties": {"issue": {"type": "string", "minLength": 1}},
                    "required": ["issue"],
                    "additionalProperties": False,
                },
                "requires_any": None,
            }
        ],
    }


def _mcp_body(
    method: str,
    *,
    rpc_id: int | str = 1,
    params: dict[str, Any] | None = None,
    meta_extra: dict[str, Any] | None = None,
) -> bytes:
    meta: dict[str, Any] = {VERSION_KEY: VERSION, CAPABILITIES: {}}
    if meta_extra:
        meta.update(meta_extra)
    full_params: dict[str, Any] = {"_meta": meta}
    if params:
        full_params.update(params)
    payload = {"jsonrpc": "2.0", "id": rpc_id, "method": method, "params": full_params}
    return json.dumps(payload, separators=(",", ":")).encode("utf-8")


def _mcp_headers(method: str, *, tool_name: str | None = None) -> dict[str, str]:
    headers = {
        "Content-Type": "application/json",
        "MCP-Protocol-Version": VERSION,
        "Mcp-Method": method,
    }
    if tool_name is not None:
        headers["Mcp-Name"] = tool_name
    return headers


def _http_request(
    address: tuple[str, int],
    method: str,
    path: str,
    *,
    body: bytes = b"",
    headers: dict[str, str] | list[tuple[str, str]] | None = None,
) -> tuple[int, bytes, dict[str, str]]:
    conn = http.client.HTTPConnection(address[0], address[1], timeout=5.0)
    try:
        if isinstance(headers, list):
            conn.putrequest(method, path)
            conn.putheader("Content-Length", str(len(body)))
            for k, v in headers:
                conn.putheader(k, v)
            conn.endheaders(body)
        else:
            conn.request(method, path, body=body, headers=headers or {})
        resp = conn.getresponse()
        raw = resp.read()
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, raw, resp_headers
    finally:
        conn.close()


def _signed_mcp(
    front: FrontApp,
    key: PrivateKey,
    clock: _FakeClock,
    method: str,
    *,
    rpc_id: int | str = 1,
    params: dict[str, Any] | None = None,
    meta_extra: dict[str, Any] | None = None,
    tool_name: str | None = None,
    timestamp_offset: int = 0,
    nonce: str | None = None,
    origin: str | None = None,
) -> tuple[int, bytes]:
    body = _mcp_body(method, rpc_id=rpc_id, params=params, meta_extra=meta_extra)
    hdrs = _mcp_headers(method, tool_name=tool_name)
    sig_hdrs = wire.sign_request(
        key,
        origin=origin or front.origin,
        method="POST",
        path="/mcp",
        body=body,
        now=int(clock()) + timestamp_offset,
        nonce=nonce or os.urandom(16).hex(),
    )
    hdrs.update(sig_hdrs)
    status, raw, _ = _http_request(front.address, "POST", "/mcp", body=body, headers=hdrs)
    return status, raw


def _run_admin(
    data_dir: Path,
    *args: str,
    clock: _FakeClock | None = None,
) -> tuple[int, str, str]:
    out = io.StringIO()
    err = io.StringIO()
    code = admin.main(
        ["--data", str(data_dir), *args],
        stdout=out,
        stderr=err,
        clock=clock if clock is not None else _FakeClock(),
    )
    return code, out.getvalue(), err.getvalue()


@unittest.skipUnless(HAVE_CRYPTO, "needs the pinned cryptography package")
class FrontEndToEndTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.data_dir = Path(self._tmp.name)
        self.db_path = self.data_dir / "front.sqlite"
        self.clock = _FakeClock()
        self.store = LicitStore(self.db_path, clock=self.clock)
        self.link = _FakeBrokerLink()
        self.recorder = AdmissionRecorder(self.store)
        self.gateway = Gateway(
            control=self.recorder,
            catalog=self.store.catalog(),
            broker=broker_callable(self.link, self.recorder),
            unmapped_reason="unmapped_identity",
        )
        self.verifier = DeviceVerifier(self.store, clock=self.clock)
        self.front = FrontApp(
            self.store,
            self.gateway,
            self.verifier,
            bind=("127.0.0.1", 0),
            clock=self.clock,
            pair_rate_limit_requests=100,
        )
        self.front.start()

    def tearDown(self) -> None:
        self.front.stop()
        self.store.close()
        self._tmp.cleanup()

    def _pair_and_approve(self, key: PrivateKey, person: str, caller_name: str) -> str:
        start_body = json.dumps(
            {"public_key": wire.b64u(key.public_bytes()), "label": caller_name}
        ).encode("utf-8")
        status, raw, _ = _http_request(
            self.front.address,
            "POST",
            "/pair/start",
            body=start_body,
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(status, 200, raw)
        started = json.loads(raw)
        code = started["code"]
        self.assertEqual(started["device_id"], key_id(key.public_bytes()))
        self.assertEqual(len(started["device_id"]), KEY_ID_HEX)

        # Before approval, /pair/status returns {"approved": false}.
        status_hdrs = wire.sign_request(
            key,
            origin=self.front.origin,
            method="POST",
            path="/pair/status",
            body=b"{}",
            now=int(self.clock()),
            nonce=os.urandom(16).hex(),
        )
        st, st_raw, _ = _http_request(
            self.front.address,
            "POST",
            "/pair/status",
            body=b"{}",
            headers={"Content-Type": "application/json", **status_hdrs},
        )
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(st_raw), {"approved": False})

        # Approve via admin command.
        rc, _, err = _run_admin(
            self.data_dir,
            "pair",
            "approve",
            code,
            "--person",
            person,
            "--caller",
            caller_name,
            clock=self.clock,
        )
        self.assertEqual(rc, 0, err)

        # After approval, /pair/status returns {"approved": true}.
        status_hdrs2 = wire.sign_request(
            key,
            origin=self.front.origin,
            method="POST",
            path="/pair/status",
            body=b"{}",
            now=int(self.clock()),
            nonce=os.urandom(16).hex(),
        )
        st2, st_raw2, _ = _http_request(
            self.front.address,
            "POST",
            "/pair/status",
            body=b"{}",
            headers={"Content-Type": "application/json", **status_hdrs2},
        )
        self.assertEqual(st2, 200)
        self.assertEqual(json.loads(st_raw2), {"approved": True})
        return started["device_id"]

    # 1. Pair a device, approve it, and call tools/list and one tool through HTTP end to end.
    def test_01_pair_approve_and_call_end_to_end(self) -> None:
        self.store.put_connections("broker", {"connections": [_github_description()]})
        self.store.add_person("alice")
        self.store.set_grant(
            "alice",
            "github",
            Grant(
                principal="alice",
                provider="github",
                workspace="org",
                resources=frozenset({"org/repo"}),
            ),
        )
        key = PrivateKey.generate()
        self._pair_and_approve(key, "alice", "laptop")

        # tools/list
        st, raw = _signed_mcp(self.front, key, self.clock, "tools/list", rpc_id=1)
        self.assertEqual(st, 200)
        listed = json.loads(raw)
        tool_names = [t["name"] for t in listed["result"]["tools"]]
        self.assertEqual(tool_names, ["github_repo_read"])

        # tools/call
        st, raw = _signed_mcp(
            self.front,
            key,
            self.clock,
            "tools/call",
            rpc_id=2,
            params={"name": "github_repo_read", "arguments": {"repo": "org/repo"}},
            tool_name="github_repo_read",
        )
        self.assertEqual(st, 200)
        reply = json.loads(raw)
        self.assertEqual(reply["result"]["structuredContent"]["echo"], "org/repo")
        self.assertEqual(len(self.link.frames), 1)
        self.assertEqual(self.link.frames[0].principal, "alice")
        self.assertEqual(self.link.frames[0].operation, "github_repo_read")

        # Notification returns 202 with empty body.
        notif_body = json.dumps(
            {"jsonrpc": "2.0", "method": "notifications/initialized"}
        ).encode("utf-8")
        notif_hdrs = wire.sign_request(
            key,
            origin=self.front.origin,
            method="POST",
            path="/mcp",
            body=notif_body,
            now=int(self.clock()),
            nonce=os.urandom(16).hex(),
        )
        nst, nraw, _ = _http_request(
            self.front.address,
            "POST",
            "/mcp",
            body=notif_body,
            headers={"Content-Type": "application/json", **notif_hdrs},
        )
        self.assertEqual(nst, 202)
        self.assertEqual(nraw, b"")

        # Healthz and 404.
        hst, hraw, _ = _http_request(self.front.address, "GET", "/healthz")
        self.assertEqual(hst, 200)
        self.assertEqual(json.loads(hraw), {"ok": True})
        nf_st, nf_raw, _ = _http_request(self.front.address, "GET", "/nope")
        self.assertEqual(nf_st, 404)
        self.assertEqual(nf_raw, b"")

    # 2. Unknown, unapproved, bad signature, replayed nonce, timestamp 61s off -> 401 identical empty body + 1 masked receipt each.
    def test_02_unverified_requests_401_and_masked_receipts(self) -> None:
        self.store.put_connections("broker", {"connections": [_github_description()]})
        self.store.add_person("alice")
        self.store.set_grant(
            "alice",
            "github",
            Grant(
                principal="alice",
                provider="github",
                workspace="org",
                resources=frozenset({"org/repo"}),
            ),
        )
        approved_key = PrivateKey.generate()
        self._pair_and_approve(approved_key, "alice", "laptop")

        unknown_key = PrivateKey.generate()
        unapproved_key = PrivateKey.generate()
        devices.start_pairing(self.store, unapproved_key.public_bytes(), "pending-box", clock=self.clock)

        # Capture a valid request first so we can replay its exact nonce.
        replay_nonce = os.urandom(16).hex()
        st_ok, _ = _signed_mcp(
            self.front, approved_key, self.clock, "tools/list", rpc_id=10, nonce=replay_nonce
        )
        self.assertEqual(st_ok, 200)

        before_count = len(self.store.receipts())
        bodies: list[bytes] = []

        # (a) unknown device
        st, raw = _signed_mcp(self.front, unknown_key, self.clock, "tools/list", rpc_id=11)
        self.assertEqual(st, 401)
        bodies.append(raw)

        # (b) unapproved device
        st, raw = _signed_mcp(self.front, unapproved_key, self.clock, "tools/list", rpc_id=12)
        self.assertEqual(st, 401)
        bodies.append(raw)

        # (c) bad signature (tamper body after signing)
        body = _mcp_body("tools/list", rpc_id=13)
        hdrs = _mcp_headers("tools/list")
        hdrs.update(
            wire.sign_request(
                approved_key,
                origin=self.front.origin,
                method="POST",
                path="/mcp",
                body=body,
                now=int(self.clock()),
                nonce=os.urandom(16).hex(),
            )
        )
        st, raw, _ = _http_request(self.front.address, "POST", "/mcp", body=body + b" ", headers=hdrs)
        self.assertEqual(st, 401)
        bodies.append(raw)

        # (d) replayed nonce
        st, raw = _signed_mcp(
            self.front, approved_key, self.clock, "tools/list", rpc_id=14, nonce=replay_nonce
        )
        self.assertEqual(st, 401)
        bodies.append(raw)

        # (e) timestamp 61 seconds off
        st, raw = _signed_mcp(
            self.front,
            approved_key,
            self.clock,
            "tools/list",
            rpc_id=15,
            timestamp_offset=61,
        )
        self.assertEqual(st, 401)
        bodies.append(raw)

        # All 5 bodies are empty JSON and byte-for-byte identical.
        self.assertEqual(len(bodies), 5)
        self.assertEqual(set(bodies), {b"{}"})

        # Each left exactly one masked receipt.
        after = self.store.receipts()
        new_receipts = after[before_count:]
        self.assertEqual(len(new_receipts), 5)
        reasons = [r["reason"] for r in new_receipts]
        self.assertEqual(
            reasons,
            ["unknown_key", "unapproved", "bad_signature", "replayed", "expired"],
        )
        for r in new_receipts:
            self.assertEqual(r["outcome"], "denied")
            self.assertEqual(r["person"], "unmapped")

    # 3. Stopped caller refused; person's other caller still works. Stopping person refuses all. Lift restores.
    def test_03_stop_and_lift_caller_and_person(self) -> None:
        self.store.put_connections("broker", {"connections": [_github_description()]})
        self.store.add_person("alice")
        self.store.set_grant(
            "alice",
            "github",
            Grant(
                principal="alice",
                provider="github",
                workspace="org",
                resources=frozenset({"org/repo"}),
            ),
        )
        key_a = PrivateKey.generate()
        key_b = PrivateKey.generate()
        dev_a = self._pair_and_approve(key_a, "alice", "laptop")
        dev_b = self._pair_and_approve(key_b, "alice", "cli")

        # Both work.
        self.assertEqual(_signed_mcp(self.front, key_a, self.clock, "tools/list")[0], 200)
        self.assertEqual(_signed_mcp(self.front, key_b, self.clock, "tools/list")[0], 200)

        # Stop laptop only: caller still resolves (for receipt attribution), gates deny, MCP returns -32602.
        rc, _, err = _run_admin(
            self.data_dir, "caller", "stop", "laptop", "--person", "alice", clock=self.clock
        )
        self.assertEqual(rc, 0, err)

        self.assertEqual(self.store.resolve(Caller(kind="device", key=dev_a)), ("alice", "laptop"))
        with self.assertRaises(Denied):
            self.store.gates("alice", "laptop")
        self.assertEqual(self.store.resolve(Caller(kind="device", key=dev_b)), ("alice", "cli"))
        st_a, raw_a = _signed_mcp(self.front, key_a, self.clock, "tools/list")
        self.assertEqual(st_a, 200)
        self.assertEqual(json.loads(raw_a)["error"]["code"], -32602)
        st_b, raw_b = _signed_mcp(self.front, key_b, self.clock, "tools/list")
        self.assertEqual(st_b, 200)
        self.assertIn("result", json.loads(raw_b))

        # Stop person alice -> both refused with -32602.
        rc, _, err = _run_admin(self.data_dir, "person", "stop", "alice", clock=self.clock)
        self.assertEqual(rc, 0, err)
        with self.assertRaises(Denied):
            self.store.gates("alice", "laptop")
        with self.assertRaises(Denied):
            self.store.gates("alice", "cli")
        st_a2, raw_a2 = _signed_mcp(self.front, key_a, self.clock, "tools/list")
        self.assertEqual(st_a2, 200)
        self.assertEqual(json.loads(raw_a2)["error"]["code"], -32602)
        st_b2, raw_b2 = _signed_mcp(self.front, key_b, self.clock, "tools/list")
        self.assertEqual(st_b2, 200)
        self.assertEqual(json.loads(raw_b2)["error"]["code"], -32602)

        # Lift person alice -> cli works again, laptop still stopped.
        rc, _, err = _run_admin(self.data_dir, "person", "lift", "alice", clock=self.clock)
        self.assertEqual(rc, 0, err)
        st_b3, raw_b3 = _signed_mcp(self.front, key_b, self.clock, "tools/list")
        self.assertEqual(st_b3, 200)
        self.assertIn("result", json.loads(raw_b3))
        st_a3, raw_a3 = _signed_mcp(self.front, key_a, self.clock, "tools/list")
        self.assertEqual(st_a3, 200)
        self.assertEqual(json.loads(raw_a3)["error"]["code"], -32602)

        # Lift laptop -> laptop works again.
        rc, _, err = _run_admin(
            self.data_dir, "caller", "lift", "laptop", "--person", "alice", clock=self.clock
        )
        self.assertEqual(rc, 0, err)
        st_a4, raw_a4 = _signed_mcp(self.front, key_a, self.clock, "tools/list")
        self.assertEqual(st_a4, 200)
        self.assertIn("result", json.loads(raw_a4))

    # 4. Grant revoked through admin command applies on next request without restart.
    def test_04_grant_revoked_via_admin_applies_without_restart(self) -> None:
        self.store.put_connections("broker", {"connections": [_github_description()]})
        rc, _, err = _run_admin(self.data_dir, "person", "add", "alice", clock=self.clock)
        self.assertEqual(rc, 0, err)
        rc, _, err = _run_admin(
            self.data_dir,
            "grant",
            "set",
            "alice",
            "github",
            "--workspace",
            "org",
            "--resources",
            "org/repo",
            clock=self.clock,
        )
        self.assertEqual(rc, 0, err)

        key = PrivateKey.generate()
        self._pair_and_approve(key, "alice", "laptop")

        # Call succeeds before revoke.
        st, raw = _signed_mcp(
            self.front,
            key,
            self.clock,
            "tools/call",
            rpc_id=1,
            params={"name": "github_repo_read", "arguments": {"repo": "org/repo"}},
            tool_name="github_repo_read",
        )
        self.assertEqual(st, 200)
        self.assertIn("result", json.loads(raw))

        # Revoke via a separate process (real subprocess CLI invocation).
        gateway_root = Path(__file__).resolve().parents[2]
        proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "licit.admin",
                "--data",
                str(self.data_dir),
                "grant",
                "revoke",
                "alice",
                "github",
            ],
            cwd=str(gateway_root),
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)

        # Very next request is refused with no restart!
        st2, raw2 = _signed_mcp(
            self.front,
            key,
            self.clock,
            "tools/call",
            rpc_id=2,
            params={"name": "github_repo_read", "arguments": {"repo": "org/repo"}},
            tool_name="github_repo_read",
        )
        self.assertEqual(st2, 200)
        err_reply = json.loads(raw2)
        self.assertIn("error", err_reply)
        self.assertEqual(err_reply["error"]["code"], -32602)

        # tools/list is now empty.
        st3, raw3 = _signed_mcp(self.front, key, self.clock, "tools/list", rpc_id=3)
        self.assertEqual(st3, 200)
        self.assertEqual(json.loads(raw3)["result"]["tools"], [])

    # 5 + F-01: Company of two: Alice never sees Bob's private tools; calling one leaves identical HTTP reply AND identical receipt row.
    def test_05_company_of_two_private_connection_invisibility_and_f01_receipts(self) -> None:
        self.store.put_connections(
            "broker",
            {
                "connections": [
                    _github_description(owner=None, name="github"),
                    _linear_description(owner="bob", name="linearb"),
                ]
            },
        )
        self.store.add_person("alice")
        self.store.add_person("bob")
        self.store.set_grant(
            "alice",
            "github",
            Grant(principal="alice", provider="github", workspace="org", resources=frozenset({"org/r"})),
        )
        self.store.set_grant(
            "bob",
            "github",
            Grant(principal="bob", provider="github", workspace="org", resources=frozenset({"org/r"})),
        )
        self.store.set_grant(
            "bob",
            "linearb",
            Grant(principal="bob", provider="linearb", workspace="bob-ws", resources=frozenset({"BOB"})),
        )

        alice_key = PrivateKey.generate()
        bob_key = PrivateKey.generate()
        self._pair_and_approve(alice_key, "alice", "alice-laptop")
        self._pair_and_approve(bob_key, "bob", "bob-laptop")

        # Alice's tools/list never shows Bob's private tools.
        st, raw = _signed_mcp(self.front, alice_key, self.clock, "tools/list", rpc_id=1)
        self.assertEqual(st, 200)
        alice_tools = [t["name"] for t in json.loads(raw)["result"]["tools"]]
        self.assertEqual(alice_tools, ["github_repo_read"])
        self.assertNotIn(b"linearb", raw)

        # Alice calls Bob's private tool vs a nonexistent tool (same id) -> byte-for-byte identical HTTP reply!
        before_alice = len(self.store.receipts(person="alice"))
        st_priv, raw_priv = _signed_mcp(
            self.front,
            alice_key,
            self.clock,
            "tools/call",
            rpc_id=99,
            params={"name": "linearb_issue_read", "arguments": {"issue": "BOB-1"}},
            tool_name="linearb_issue_read",
        )
        st_missing, raw_missing = _signed_mcp(
            self.front,
            alice_key,
            self.clock,
            "tools/call",
            rpc_id=99,
            params={"name": "nonexistent_issue_read", "arguments": {"issue": "BOB-1"}},
            tool_name="nonexistent_issue_read",
        )
        self.assertEqual(st_priv, st_missing)
        self.assertEqual(raw_priv, raw_missing)
        self.assertIn("error", json.loads(raw_priv))

        # F-01: The two receipt rows for Alice must be identical in all policy fields.
        alice_new = self.store.receipts(person="alice")[before_alice:]
        self.assertEqual(len(alice_new), 2)
        keys = ("person", "caller", "method", "connection", "operation", "outcome", "reason")
        row_priv = tuple(alice_new[0][k] for k in keys)
        row_missing = tuple(alice_new[1][k] for k in keys)
        self.assertEqual(row_priv, row_missing)
        self.assertEqual(
            row_priv,
            ("alice", "alice-laptop", "tools/call", None, None, "denied", "unknown_operation"),
        )

        # Bob sees both and can call his own private tool.
        st_b, raw_b = _signed_mcp(self.front, bob_key, self.clock, "tools/list", rpc_id=1)
        self.assertEqual(st_b, 200)
        bob_tools = [t["name"] for t in json.loads(raw_b)["result"]["tools"]]
        self.assertEqual(bob_tools, ["github_repo_read", "linearb_issue_read"])

        st_bc, raw_bc = _signed_mcp(
            self.front,
            bob_key,
            self.clock,
            "tools/call",
            rpc_id=2,
            params={"name": "linearb_issue_read", "arguments": {"issue": "BOB-1"}},
            tool_name="linearb_issue_read",
        )
        self.assertEqual(st_bc, 200)
        self.assertEqual(json.loads(raw_bc)["result"]["structuredContent"]["echo"], "BOB-1")

        # F-01 + F-04: admin receipts without --as bob never prints linearb; shows only a count
        # (1 private grant_set + 1 private tools/call = 2).
        rc, adm_plain, err = _run_admin(self.data_dir, "receipts", "--last", "20", clock=self.clock)
        self.assertEqual(rc, 0, err)
        self.assertNotIn("linearb", adm_plain)
        self.assertIn("private_receipts\t2", adm_plain)

        rc, adm_json, err = _run_admin(
            self.data_dir, "receipts", "--last", "20", "--json", clock=self.clock
        )
        self.assertEqual(rc, 0, err)
        self.assertNotIn("linearb", adm_json)
        self.assertEqual(json.loads(adm_json)["private_count"], 2)

        # --as alice never prints linearb; --as bob shows Bob's own receipt.
        rc, alice_out, err = _run_admin(
            self.data_dir, "receipts", "--last", "20", "--as", "alice", clock=self.clock
        )
        self.assertEqual(rc, 0, err)
        self.assertNotIn("linearb", alice_out)

        rc, bob_out, err = _run_admin(
            self.data_dir, "receipts", "--last", "20", "--as", "bob", clock=self.clock
        )
        self.assertEqual(rc, 0, err)
        self.assertIn("linearb_issue_read", bob_out)

    # 6. Granting Alice Bob's private connection is refused. Admin listing as Alice or no person never names it.
    def test_06_private_connection_grant_refused_and_admin_listing_masked(self) -> None:
        self.store.put_connections(
            "broker",
            {
                "connections": [
                    _github_description(owner=None, name="github"),
                    _linear_description(owner="bob", name="linearb"),
                ]
            },
        )
        self.store.add_person("alice")
        self.store.add_person("bob")

        with self.assertRaises(Denied):
            self.store.set_grant(
                "alice",
                "linearb",
                Grant(principal="alice", provider="linearb", workspace="bob-ws", resources=frozenset({"BOB"})),
            )

        rc, out, err = _run_admin(
            self.data_dir,
            "grant",
            "set",
            "alice",
            "linearb",
            "--workspace",
            "bob-ws",
            "--resources",
            "BOB",
            clock=self.clock,
        )
        self.assertNotEqual(rc, 0)
        self.assertIsNone(self.store.grant("alice", "linearb"))

        # Admin listing as Alice (plain and --json) never names linearb.
        for extra in ([], ["--json"]):
            rc, out, err = _run_admin(
                self.data_dir, "connections", "--as", "alice", *extra, clock=self.clock
            )
            self.assertEqual(rc, 0, err)
            self.assertIn("github", out)
            self.assertNotIn("linearb", out)

        # Admin listing with no person (plain and --json) never names linearb, shows private count.
        rc, out_plain, err = _run_admin(self.data_dir, "connections", clock=self.clock)
        self.assertEqual(rc, 0, err)
        self.assertIn("github", out_plain)
        self.assertNotIn("linearb", out_plain)
        self.assertIn("1", out_plain)

        rc, out_json, err = _run_admin(self.data_dir, "connections", "--json", clock=self.clock)
        self.assertEqual(rc, 0, err)
        self.assertNotIn("linearb", out_json)
        parsed = json.loads(out_json)
        self.assertEqual(parsed["private_count"], 1)
        self.assertEqual([c["name"] for c in parsed["connections"]], ["github"])

        # Listing as Bob DOES show linearb.
        rc, out_bob, err = _run_admin(
            self.data_dir, "connections", "--as", "bob", "--json", clock=self.clock
        )
        self.assertEqual(rc, 0, err)
        self.assertEqual(
            [c["name"] for c in json.loads(out_bob)["connections"]], ["github", "linearb"]
        )

    # 7. principal/user/caller fields in body or _meta cannot change who the caller is.
    def test_07_identity_fields_in_body_or_meta_refused_with_real_person_receipt(self) -> None:
        self.store.put_connections("broker", {"connections": [_github_description()]})
        self.store.add_person("alice")
        self.store.add_person("bob")
        self.store.set_grant(
            "alice",
            "github",
            Grant(principal="alice", provider="github", workspace="org", resources=frozenset({"org/r"})),
        )
        alice_key = PrivateKey.generate()
        self._pair_and_approve(alice_key, "alice", "laptop")

        for field_name in ("principal", "user", "caller"):
            before = len(self.store.receipts())
            st, raw = _signed_mcp(
                self.front,
                alice_key,
                self.clock,
                "tools/call",
                rpc_id=1,
                params={
                    "name": "github_repo_read",
                    "arguments": {"repo": "org/r", field_name: "bob"},
                },
                tool_name="github_repo_read",
            )
            self.assertEqual(st, 200)
            self.assertEqual(json.loads(raw)["error"]["code"], -32602)
            new_r = self.store.receipts()[before:]
            self.assertEqual(len(new_r), 1)
            self.assertEqual(new_r[0]["person"], "alice")
            self.assertEqual(new_r[0]["reason"], "forbidden_argument")

            before = len(self.store.receipts())
            st, raw = _signed_mcp(
                self.front,
                alice_key,
                self.clock,
                "tools/list",
                rpc_id=2,
                meta_extra={field_name: "bob"},
            )
            self.assertEqual(st, 200)
            self.assertEqual(json.loads(raw)["error"]["code"], -32602)
            new_r = self.store.receipts()[before:]
            self.assertEqual(len(new_r), 1)
            self.assertEqual(new_r[0]["person"], "alice")
            self.assertEqual(new_r[0]["reason"], "forbidden_argument")

        self.assertEqual(len(self.link.frames), 0)

    # 8. Pairing: single use, expiry, 5 wrong approvals lock for a minute, 21st waiting pairing refused.
    def test_08_pairing_single_use_expiry_lockout_and_capacity(self) -> None:
        self.store.add_person("alice")

        # Single use
        k1 = PrivateKey.generate()
        _, code1 = devices.start_pairing(self.store, k1.public_bytes(), "dev-1", clock=self.clock)
        self.assertEqual(len(code1), 9)
        self.assertEqual(code1[4], "-")
        devices.approve(self.store, code1, "alice", "dev-1", clock=self.clock)
        with self.assertRaises(PairingInvalidCode):
            devices.approve(self.store, code1, "alice", "dev-1-dup", clock=self.clock)

        # Expiry (10 minutes = 600s)
        k2 = PrivateKey.generate()
        _, code2 = devices.start_pairing(self.store, k2.public_bytes(), "dev-2", clock=self.clock)
        self.clock.advance(601)
        with self.assertRaises(PairingInvalidCode):
            devices.approve(self.store, code2, "alice", "dev-2", clock=self.clock)

        # 5 wrong approvals lock for a minute
        k3 = PrivateKey.generate()
        with tempfile.TemporaryDirectory() as lock_tmp:
            lock_store = LicitStore(Path(lock_tmp) / "front.sqlite", clock=self.clock)
            try:
                lock_store.add_person("alice")
                _, good_code = devices.start_pairing(
                    lock_store, k3.public_bytes(), "dev-3", clock=self.clock
                )
                for _ in range(4):
                    with self.assertRaises(PairingInvalidCode):
                        devices.approve(lock_store, "2222-2222", "alice", "dev-3", clock=self.clock)
                with self.assertRaises(PairingLocked):
                    devices.approve(lock_store, "2222-2222", "alice", "dev-3", clock=self.clock)

                # During the 1-minute lockout, even the valid code is refused.
                self.clock.advance(30)
                with self.assertRaises(PairingLocked):
                    devices.approve(lock_store, good_code, "alice", "dev-3", clock=self.clock)

                # After 1 minute, the valid code succeeds.
                self.clock.advance(31)
                devices.approve(lock_store, good_code, "alice", "dev-3", clock=self.clock)
            finally:
                lock_store.close()

        # 21st waiting pairing is refused
        with tempfile.TemporaryDirectory() as cap_tmp:
            cap_store = LicitStore(Path(cap_tmp) / "front.sqlite", clock=self.clock)
            try:
                for i in range(20):
                    k = PrivateKey.generate()
                    devices.start_pairing(cap_store, k.public_bytes(), f"d-{i}", clock=self.clock)
                k21 = PrivateKey.generate()
                with self.assertRaises(PairingFull):
                    devices.start_pairing(cap_store, k21.public_bytes(), "d-20", clock=self.clock)
            finally:
                cap_store.close()

    # 9. Receipts contain no argument value (search whole SQLite file bytes).
    def test_09_receipts_never_store_argument_values_in_sqlite(self) -> None:
        self.store.put_connections("broker", {"connections": [_github_description()]})
        self.store.add_person("alice")
        self.store.set_grant(
            "alice",
            "github",
            Grant(principal="alice", provider="github", workspace="org", resources=frozenset({"org/r"})),
        )
        key = PrivateKey.generate()
        self._pair_and_approve(key, "alice", "laptop")

        marker = "argval-" + os.urandom(12).hex()

        st, _ = _signed_mcp(
            self.front,
            key,
            self.clock,
            "tools/call",
            rpc_id=1,
            params={"name": "github_repo_read", "arguments": {"repo": marker}},
            tool_name="github_repo_read",
        )
        self.assertEqual(st, 200)

        _signed_mcp(
            self.front,
            key,
            self.clock,
            "tools/call",
            rpc_id=2,
            params={"name": "github_repo_read", "arguments": {"repo": marker, "user": marker}},
            tool_name="github_repo_read",
        )

        _signed_mcp(
            self.front,
            key,
            self.clock,
            "tools/call",
            rpc_id=3,
            params={"name": marker, "arguments": {"repo": marker}},
            tool_name=marker,
        )

        raw_db = self.db_path.read_bytes()
        self.assertNotIn(marker.encode("utf-8"), raw_db)
        self.assertGreaterEqual(len(self.store.receipts()), 3)

    # 10. Store survives a restart: people, callers, grants, stops, and old receipts are kept.
    def test_10_store_survives_restart(self) -> None:
        self.store.put_connections("broker", {"connections": [_github_description()]})
        self.store.add_person("alice")
        self.store.add_person("bob")
        self.store.set_grant(
            "alice",
            "github",
            Grant(principal="alice", provider="github", workspace="org", resources=frozenset({"org/r"})),
        )
        k_alice = PrivateKey.generate()
        k_bob = PrivateKey.generate()
        dev_alice = self._pair_and_approve(k_alice, "alice", "laptop")
        dev_bob = self._pair_and_approve(k_bob, "bob", "desktop")

        self.assertEqual(_signed_mcp(self.front, k_alice, self.clock, "tools/list")[0], 200)
        self.store.stop("bob")
        old_receipts = self.store.receipts()
        self.assertGreater(len(old_receipts), 0)

        self.front.stop()
        self.store.close()

        reopened = LicitStore(self.db_path, clock=self.clock)
        try:
            self.assertEqual(
                reopened.resolve(Caller(kind="device", key=dev_alice)), ("alice", "laptop")
            )
            self.assertEqual(
                reopened.resolve(Caller(kind="device", key=dev_bob)), ("bob", "desktop")
            )
            with self.assertRaises(Denied):
                reopened.gates("bob", "desktop")
            grant_info = reopened.grant("alice", "github")
            self.assertIsNotNone(grant_info)
            assert grant_info is not None
            self.assertEqual(grant_info[0].workspace, "org")
            self.assertEqual(len(reopened.receipts()), len(old_receipts))
            self.assertIn("github_repo_read", reopened.catalog().operation_names())
        finally:
            reopened.close()

    # 11. front.sqlite is created 0600, and unsafe permissions are refused.
    def test_11_front_sqlite_is_0600(self) -> None:
        self.assertEqual(stat.S_IMODE(self.db_path.stat().st_mode), 0o600)
        self.front.stop()
        self.store.close()
        os.chmod(self.db_path, 0o644)
        with self.assertRaises(PermissionError):
            LicitStore(self.db_path, clock=self.clock)
        os.chmod(self.db_path, 0o600)

    # 12. Constructors refuse non-loopback bind without allow_non_loopback=True and explicit origins.
    def test_12_non_loopback_bind_refused_without_flag(self) -> None:
        for host in ("0.0.0.0", "192.0.2.10", "::", "example.com"):
            with self.assertRaises(ValueError):
                FrontApp(self.store, self.gateway, self.verifier, bind=(host, 0))
            with self.assertRaises(ValueError):
                FrontApp(
                    self.store,
                    self.gateway,
                    self.verifier,
                    bind=(host, 0),
                    allow_non_loopback=True,
                )
        app = FrontApp(
            self.store,
            self.gateway,
            self.verifier,
            bind=("0.0.0.0", 0),
            allow_non_loopback=True,
            origins=["https://licit.example.com"],
        )
        self.assertIsNotNone(app)

    # F-02 (all three required tests): direct SQLite transactions, monotonic grant versions, concurrent admin writes.
    def test_13_f02_direct_sqlite_release_monotonic_versions_and_concurrent_admin(self) -> None:
        self.store.put_connections("broker", {"connections": [_github_description()]})
        self.store.add_person("alice")
        self.store.set_grant(
            "alice",
            "github",
            Grant(principal="alice", provider="github", workspace="org", resources=frozenset({"org/r"})),
        )
        key = PrivateKey.generate()
        dev_id = self._pair_and_approve(key, "alice", "laptop")
        caller = Caller(kind="device", key=dev_id)

        body = _mcp_body(
            "tools/call",
            rpc_id=1,
            params={"name": "github_repo_read", "arguments": {"repo": "org/r"}},
        )
        hdrs = _mcp_headers("tools/call", tool_name="github_repo_read")

        # F-02 test 3: adding charlie via a second LicitStore while Alice's broker call is in flight
        # must NOT disrupt Alice's release!
        def _add_charlie(stage: str) -> None:
            if stage == "before_release":
                with LicitStore(self.db_path, clock=self.clock) as other:
                    other.add_person("charlie")

        ok_reply = self.gateway.handle(caller, body, hdrs, checkpoint=_add_charlie)
        assert ok_reply is not None
        self.assertIn("result", ok_reply)
        self.assertTrue(self.store.has_person("charlie"))

        # F-02 test 1: stopping Alice via a second LicitStore on "before_release" withholds broker
        # result, returns -32602 Unavailable operation, and writes a stopped denial receipt.
        before = len(self.store.receipts(person="alice"))

        def _stop_alice(stage: str) -> None:
            if stage == "before_release":
                with LicitStore(self.db_path, clock=self.clock) as other:
                    other.stop("alice")

        stopped_reply = self.gateway.handle(caller, body, hdrs, checkpoint=_stop_alice)
        assert stopped_reply is not None
        self.assertIn("error", stopped_reply)
        self.assertEqual(stopped_reply["error"]["code"], -32602)
        self.assertEqual(stopped_reply["error"]["message"], "Unavailable operation")
        new_rcpts = self.store.receipts(person="alice")[before:]
        self.assertEqual(len(new_rcpts), 1)
        self.assertEqual(new_rcpts[0]["outcome"], "denied")
        self.assertEqual(new_rcpts[0]["reason"], "stopped")

        # Also test stop + lift mid-flight (P-24): lift never revives held pending op.
        self.store.lift("alice")

        def _stop_and_lift(stage: str) -> None:
            if stage == "before_release":
                with LicitStore(self.db_path, clock=self.clock) as other:
                    other.stop("alice")
                    other.lift("alice")

        p24_reply = self.gateway.handle(caller, body, hdrs, checkpoint=_stop_and_lift)
        assert p24_reply is not None
        self.assertIn("error", p24_reply)
        self.assertEqual(p24_reply["error"]["code"], -32602)

        # F-02 test 2: revoke + re-grant via a second LicitStore keeps grant version monotonic (== 2) across restarts.
        with LicitStore(self.db_path, clock=self.clock) as other:
            other.revoke_grant("alice", "github")
            other.set_grant(
                "alice",
                "github",
                Grant(
                    principal="alice",
                    provider="github",
                    workspace="org",
                    resources=frozenset({"org/r"}),
                ),
            )
        g_live = self.store.grant("alice", "github")
        self.assertIsNotNone(g_live)
        assert g_live is not None
        self.assertEqual(g_live[1], 2)

        self.front.stop()
        self.store.close()
        with LicitStore(self.db_path, clock=self.clock) as reopened:
            g_reopened = reopened.grant("alice", "github")
            self.assertIsNotNone(g_reopened)
            assert g_reopened is not None
            self.assertEqual(g_reopened[1], 2)

    # F-06: boundary replay (T+60 verified at T+0.1, replayed at T+120.5 across restart) + origin binding + bounded cache.
    def test_14_f06_durable_nonce_boundary_replay_restart_and_origin(self) -> None:
        self.store.add_person("alice")
        key = PrivateKey.generate()
        self._pair_and_approve(key, "alice", "laptop")

        # Wrong origin is refused with 401 bad_signature.
        st_wrong_origin, raw_wrong_origin = _signed_mcp(
            self.front,
            key,
            self.clock,
            "tools/list",
            origin="https://other-licit.example",
        )
        self.assertEqual(st_wrong_origin, 401)
        self.assertEqual(raw_wrong_origin, b"{}")

        # Boundary test from F-06: sign with now = T + 60, verify at clock = T + 0.1,
        # advance clock to T + 120.5, and assert replay is STILL refused across restart!
        t0 = int(BASE_TIME) + 10_000
        self.clock.now = t0 + 0.1
        boundary_nonce = os.urandom(16).hex()
        origin = self.front.origin
        hdrs = wire.sign_request(
            key,
            origin=origin,
            method="POST",
            path="/mcp",
            body=b"{}",
            now=t0 + 60,
            nonce=boundary_nonce,
        )
        req = Request(method="POST", path="/mcp", headers=hdrs, body=b"{}")

        v1 = DeviceVerifier(self.store, clock=self.clock, origins=[origin])
        self.assertIsNotNone(v1.verify(req))

        # Close store & reopen fresh store + fresh DeviceVerifier at clock = T + 120.5.
        self.front.stop()
        self.store.close()
        self.clock.now = t0 + 120.5
        with LicitStore(self.db_path, clock=self.clock) as reopened:
            v2 = DeviceVerifier(reopened, clock=self.clock, origins=[origin])
            self.assertIsNone(v2.verify(req))
            self.assertEqual(v2.last_reason(), "replayed")

            # Bounded nonce cache refuses new nonce when full and never evicts live nonces.
            small = DeviceVerifier(reopened, clock=self.clock, origins=[origin], max_nonces=2)
            n_extra = os.urandom(16).hex()
            req_extra = Request(
                method="POST",
                path="/mcp",
                headers=wire.sign_request(
                    key,
                    origin=origin,
                    method="POST",
                    path="/mcp",
                    body=b"{}",
                    now=int(self.clock()),
                    nonce=n_extra,
                ),
                body=b"{}",
            )
            self.assertIsNotNone(small.verify(req_extra))  # 2nd live nonce (boundary_nonce + n_extra)
            req_third = Request(
                method="POST",
                path="/mcp",
                headers=wire.sign_request(
                    key,
                    origin=origin,
                    method="POST",
                    path="/mcp",
                    body=b"{}",
                    now=int(self.clock()),
                    nonce=os.urandom(16).hex(),
                ),
                body=b"{}",
            )
            self.assertIsNone(small.verify(req_third))
            self.assertEqual(small.last_reason(), "nonce_cache_full")
            # Existing live nonce is still rejected as replayed.
            self.assertIsNone(small.verify(req_extra))
            self.assertEqual(small.last_reason(), "replayed")

            # Advance past hold_until of both nonces -> new nonce succeeds.
            self.clock.advance(200)
            req_after = Request(
                method="POST",
                path="/mcp",
                headers=wire.sign_request(
                    key,
                    origin=origin,
                    method="POST",
                    path="/mcp",
                    body=b"{}",
                    now=int(self.clock()),
                    nonce=os.urandom(16).hex(),
                ),
                body=b"{}",
            )
            self.assertIsNotNone(small.verify(req_after))

    # F-10: cross-engine connection collision refused + dynamic RoutingBrokerLink + live catalog refresh.
    def test_15_f10_cross_engine_collision_refused_and_live_routing_and_catalog(self) -> None:
        self.store.add_person("alice")
        self.store.set_grant(
            "alice",
            "github",
            Grant(principal="alice", provider="github", workspace="org", resources=frozenset({"org/r"})),
        )
        self.store.set_grant(
            "alice",
            "linear",
            Grant(
                principal="alice",
                provider="linear",
                workspace="linear",
                resources=frozenset({"all"}),
            ),
        )
        key = PrivateKey.generate()
        dev_id = self._pair_and_approve(key, "alice", "laptop")
        caller = Caller(kind="device", key=dev_id)

        broker_link = _FakeBrokerLink()
        relay_link = _FakeBrokerLink()
        engine_links = {"broker": broker_link, "relay": relay_link}
        router = RoutingBrokerLink(
            lambda conn_name: engine_links.get(self.store.engine_for_connection(conn_name) or "")
        )
        rec = AdmissionRecorder(self.store)
        gw = Gateway(
            control=rec,
            catalog=self.store.catalog(),
            broker=broker_callable(router, rec),
            unmapped_reason="unmapped_identity",
        )

        # Register github on broker only initially.
        self.store.put_connections("broker", {"connections": [_github_description()]})
        # Dynamically add linear on relay with NO Gateway or RoutingBrokerLink rebuild.
        self.store.put_connections("relay", {"connections": [_linear_description(name="linear")]})

        reply = gw.handle(
            caller,
            _mcp_body(
                "tools/call",
                rpc_id=1,
                params={"name": "linear_issue_read", "arguments": {"issue": "LIN-1"}},
            ),
            _mcp_headers("tools/call", tool_name="linear_issue_read"),
        )
        assert reply is not None
        self.assertIn("result", reply)
        self.assertEqual(len(relay_link.frames), 1)

        # Relay attempting to claim "github" (owned by "broker") must be refused!
        with self.assertRaises(ValueError):
            self.store.put_connections("relay", {"connections": [_github_description()]})
        self.assertEqual(self.store.engine_for_connection("github"), "broker")

    # F-13: repeated licit-* header -> 401; repeated Mcp-Name header preserved -> -32020 header_mismatch.
    def test_16_f13_repeated_headers_preserved_and_repeated_licit_401(self) -> None:
        self.store.put_connections("broker", {"connections": [_github_description()]})
        self.store.add_person("alice")
        self.store.set_grant(
            "alice",
            "github",
            Grant(principal="alice", provider="github", workspace="org", resources=frozenset({"org/r"})),
        )
        key = PrivateKey.generate()
        self._pair_and_approve(key, "alice", "laptop")

        body = _mcp_body(
            "tools/call",
            rpc_id=1,
            params={"name": "github_repo_read", "arguments": {"repo": "org/r"}},
        )
        sig_hdrs = wire.sign_request(
            key,
            origin=self.front.origin,
            method="POST",
            path="/mcp",
            body=body,
            now=int(self.clock()),
            nonce=os.urandom(16).hex(),
        )

        # Duplicate licit-device header -> 401 {} + malformed receipt.
        before = len(self.store.receipts())
        dup_licit_headers = [
            ("Content-Type", "application/json"),
            ("MCP-Protocol-Version", VERSION),
            ("Mcp-Method", "tools/call"),
            ("Mcp-Name", "github_repo_read"),
            *sig_hdrs.items(),
            (wire.HEADER_DEVICE, sig_hdrs[wire.HEADER_DEVICE]),
        ]
        st, raw, _ = _http_request(
            self.front.address, "POST", "/mcp", body=body, headers=dup_licit_headers
        )
        self.assertEqual(st, 401)
        self.assertEqual(raw, b"{}")
        new_r = self.store.receipts()[before:]
        self.assertEqual(len(new_r), 1)
        self.assertEqual(new_r[0]["reason"], "malformed")

        # Duplicate Mcp-Name header (with valid signature) -> preserved for Gateway -> -32020 header_mismatch.
        sig_hdrs2 = wire.sign_request(
            key,
            origin=self.front.origin,
            method="POST",
            path="/mcp",
            body=body,
            now=int(self.clock()),
            nonce=os.urandom(16).hex(),
        )
        before2 = len(self.store.receipts(person="alice"))
        dup_mcp_headers = [
            ("Content-Type", "application/json"),
            ("MCP-Protocol-Version", VERSION),
            ("Mcp-Method", "tools/call"),
            ("Mcp-Name", "github_repo_read"),
            ("Mcp-Name", "other_tool"),
            *sig_hdrs2.items(),
        ]
        st2, raw2, _ = _http_request(
            self.front.address, "POST", "/mcp", body=body, headers=dup_mcp_headers
        )
        self.assertEqual(st2, 200)
        self.assertEqual(json.loads(raw2)["error"]["code"], -32020)
        new_r2 = self.store.receipts(person="alice")[before2:]
        self.assertEqual(len(new_r2), 1)
        self.assertEqual(new_r2[0]["reason"], "header_mismatch")

    # F-15: start_pairing refuses already-waiting and already-approved device ids without replacing rows.
    def test_17_f15_start_pairing_refuses_waiting_or_approved_device(self) -> None:
        self.store.put_connections("broker", {"connections": [_github_description()]})
        self.store.add_person("alice")
        self.store.set_grant(
            "alice",
            "github",
            Grant(principal="alice", provider="github", workspace="org", resources=frozenset({"org/r"})),
        )
        key = PrivateKey.generate()
        start_body = json.dumps(
            {"public_key": wire.b64u(key.public_bytes()), "label": "laptop"}
        ).encode("utf-8")

        st1, raw1, _ = _http_request(
            self.front.address,
            "POST",
            "/pair/start",
            body=start_body,
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(st1, 200)
        code = json.loads(raw1)["code"]

        # Second /pair/start while waiting is refused and does NOT replace the waiting pairing!
        st_dup_wait, raw_dup_wait, _ = _http_request(
            self.front.address,
            "POST",
            "/pair/start",
            body=start_body,
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(st_dup_wait, 400)
        self.assertEqual(raw_dup_wait, b"{}")
        with self.assertRaises(PairingError):
            devices.start_pairing(self.store, key.public_bytes(), "hijack", clock=self.clock)

        # Original code still approves cleanly.
        devices.approve(self.store, code, "alice", "laptop", clock=self.clock)

        # Unauthenticated /pair/start for an already-approved device is refused and does not disrupt it!
        st_dup_app, raw_dup_app, _ = _http_request(
            self.front.address,
            "POST",
            "/pair/start",
            body=start_body,
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(st_dup_app, 400)
        self.assertEqual(raw_dup_app, b"{}")
        self.assertEqual(
            self.store.resolve(Caller(kind="device", key=key_id(key.public_bytes()))),
            ("alice", "laptop"),
        )
        self.assertEqual(_signed_mcp(self.front, key, self.clock, "tools/list")[0], 200)

    def test_18_pair_start_rate_limit_size_cap_mcp_64kib_and_same_caller_name(self) -> None:
        # 64 KiB cap on /mcp.
        st_big, raw_big, _ = _http_request(
            self.front.address,
            "POST",
            "/mcp",
            body=b"a" * (64 * 1024 + 1),
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(st_big, 413)
        self.assertEqual(raw_big, b"{}")

        # Rate limit & size cap on /pair/start.
        limited_front = FrontApp(
            self.store,
            self.gateway,
            DeviceVerifier(self.store, clock=self.clock),
            bind=("127.0.0.1", 0),
            clock=self.clock,
            pair_rate_limit_requests=2,
            pair_rate_limit_window_s=60.0,
        )
        with limited_front:
            st_pbig, raw_pbig, _ = _http_request(
                limited_front.address,
                "POST",
                "/pair/start",
                body=b"x" * 2048,
                headers={"Content-Type": "application/json"},
            )
            self.assertEqual(st_pbig, 413)
            self.assertEqual(raw_pbig, b"{}")

            for i in range(2):
                k = PrivateKey.generate()
                b = json.dumps({"public_key": wire.b64u(k.public_bytes()), "label": f"l{i}"}).encode()
                st, _, _ = _http_request(
                    limited_front.address,
                    "POST",
                    "/pair/start",
                    body=b,
                    headers={"Content-Type": "application/json"},
                )
                self.assertEqual(st, 200)

            k3 = PrivateKey.generate()
            b3 = json.dumps({"public_key": wire.b64u(k3.public_bytes()), "label": "l3"}).encode()
            st3, raw3, _ = _http_request(
                limited_front.address,
                "POST",
                "/pair/start",
                body=b3,
                headers={"Content-Type": "application/json"},
            )
            self.assertEqual(st3, 429)
            self.assertEqual(raw3, b"{}")

        # Alice and Bob can both name their caller "laptop"; stopping Alice's leaves Bob's active.
        self.store.put_connections("broker", {"connections": [_github_description()]})
        self.store.add_person("alice")
        self.store.add_person("bob")
        for person in ("alice", "bob"):
            self.store.set_grant(
                person,
                "github",
                Grant(principal=person, provider="github", workspace="org", resources=frozenset({"org/r"})),
            )
        k_alice = PrivateKey.generate()
        k_bob = PrivateKey.generate()
        self._pair_and_approve(k_alice, "alice", "laptop")
        self._pair_and_approve(k_bob, "bob", "laptop")

        rc_amb, _, _ = _run_admin(self.data_dir, "caller", "stop", "laptop", clock=self.clock)
        self.assertNotEqual(rc_amb, 0)

        rc_ok, _, err = _run_admin(
            self.data_dir, "caller", "stop", "alice/laptop", clock=self.clock
        )
        self.assertEqual(rc_ok, 0, err)
        st_a, raw_a = _signed_mcp(self.front, k_alice, self.clock, "tools/list")
        self.assertEqual(st_a, 200)
        self.assertEqual(json.loads(raw_a)["error"]["code"], -32602)
        st_b, raw_b = _signed_mcp(self.front, k_bob, self.clock, "tools/list")
        self.assertEqual(st_b, 200)
        self.assertIn("result", json.loads(raw_b))

    def test_19_admin_cli_init_pair_list_and_caller_list(self) -> None:
        with tempfile.TemporaryDirectory() as cli_tmp:
            cli_dir = Path(cli_tmp) / "front-data"
            rc, out, err = _run_admin(cli_dir, "init", "--json", clock=self.clock)
            self.assertEqual(rc, 0, err)
            self.assertTrue(json.loads(out)["ok"])
            self.assertEqual(stat.S_IMODE((cli_dir / "front.sqlite").stat().st_mode), 0o600)

            rc, _, err = _run_admin(cli_dir, "person", "add", "bob", clock=self.clock)
            self.assertEqual(rc, 0, err)

            k_bob = PrivateKey.generate()
            with LicitStore(cli_dir / "front.sqlite", clock=self.clock) as s:
                _, code = devices.start_pairing(s, k_bob.public_bytes(), "bob-box", clock=self.clock)

            rc, plist, err = _run_admin(cli_dir, "pair", "list", "--json", clock=self.clock)
            self.assertEqual(rc, 0, err)
            self.assertEqual(len(json.loads(plist)["pairings"]), 1)

            rc, _, err = _run_admin(
                cli_dir, "pair", "approve", code, "--person", "bob", "--caller", "box", clock=self.clock
            )
            self.assertEqual(rc, 0, err)

            rc, clist, err = _run_admin(cli_dir, "caller", "list", "--json", clock=self.clock)
            self.assertEqual(rc, 0, err)
            self.assertEqual(json.loads(clist)["callers"][0]["caller"], "box")

    # C1-fix1 #1 (F-04): private receipts stay private after deletion and before cache refresh.
    def test_20_f04_private_receipt_stays_hidden_after_deletion_and_before_cache(self) -> None:
        self.store.add_person("alice")
        self.store.add_person("bob")
        priv_lin = ports.private_connection_id("linear", "bob")
        self.store.put_connections(
            "broker",
            {
                "connections": [
                    _github_description(),
                    _linear_description(owner="bob", name=priv_lin),
                ]
            },
        )
        self.store.set_grant(
            "bob",
            priv_lin,
            Grant(
                principal="bob",
                provider=priv_lin,
                workspace="bob-ws",
                resources=frozenset({"BOB"}),
            ),
        )
        bob_key = PrivateKey.generate()
        self._pair_and_approve(bob_key, "bob", "bob-box")

        # Bob calls his private tool through HTTP.
        st, _ = _signed_mcp(
            self.front,
            bob_key,
            self.clock,
            "tools/call",
            rpc_id=1,
            params={"name": f"{priv_lin}_issue_read", "arguments": {"issue": "BOB-7"}},
            tool_name=f"{priv_lin}_issue_read",
        )
        self.assertEqual(st, 200)

        # Delete the private connection from the cache (simulating tool delete + refresh).
        self.store.put_connections("broker", {"connections": [_github_description()]})

        # After deletion, admin summary, default receipts(), alice receipts, and admin CLI never show priv_lin.
        summary = self.store.admin_receipts_summary(last=50)
        self.assertNotIn(priv_lin, json.dumps(summary))
        self.assertGreaterEqual(summary["private_count"], 1)
        self.assertNotIn(priv_lin, json.dumps(self.store.receipts()))
        self.assertNotIn(priv_lin, json.dumps(self.store.receipts(person="alice")))
        rc, adm_out, err = _run_admin(self.data_dir, "receipts", "--last", "50", clock=self.clock)
        self.assertEqual(rc, 0, err)
        self.assertNotIn(priv_lin, adm_out)

        # Bob still sees his own private receipt.
        bob_rows = self.store.receipts(person="bob")
        self.assertTrue(any(r["connection"] == priv_lin for r in bob_rows))

        # Before cache ever knows a tagged private connection, receipts written for it stay hidden from admin/alice.
        priv_notion = ports.private_connection_id("notion", "bob")
        with self.assertRaises(Denied):
            self.store.set_grant(
                "alice",
                priv_notion,
                Grant(
                    principal="alice",
                    provider=priv_notion,
                    workspace="ws",
                    resources=frozenset({"r"}),
                ),
            )
        self.store.set_grant(
            "bob",
            priv_notion,
            Grant(
                principal="bob",
                provider=priv_notion,
                workspace="ws",
                resources=frozenset({"r"}),
            ),
        )
        self.store.receipt(
            principal="bob",
            binding="bob-box",
            method="tools/call",
            provider=priv_notion,
            operation=f"{priv_notion}_page_read",
            outcome="allowed",
            reason=None,
        )
        summary2 = self.store.admin_receipts_summary(last=50)
        self.assertNotIn(priv_notion, json.dumps(summary2))
        self.assertGreater(summary2["private_count"], summary["private_count"])
        self.assertNotIn(priv_notion, json.dumps(self.store.receipts()))
        self.assertNotIn(priv_notion, json.dumps(self.store.receipts(person="alice")))
        bob_rows2 = self.store.receipts(person="bob")
        self.assertTrue(any(r["connection"] == priv_notion for r in bob_rows2))

    # C1-fix1 #2: old Round-1 front.sqlite migrates on open and hides undecidable receipts.
    def test_21_old_schema_database_migrates_and_hides_undecidable_receipts(self) -> None:
        with tempfile.TemporaryDirectory() as mig_tmp:
            old_db = Path(mig_tmp) / "front.sqlite"
            fd = os.open(old_db, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600)
            os.close(fd)
            priv_deleted = ports.private_connection_id("notes", "bob")

            raw = sqlite3.connect(str(old_db))
            try:
                raw.executescript(
                    """
                    CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
                    CREATE TABLE gates (name TEXT PRIMARY KEY, active INTEGER NOT NULL, generation INTEGER NOT NULL);
                    CREATE TABLE people (name TEXT PRIMARY KEY, created_at INTEGER NOT NULL);
                    CREATE TABLE callers (
                        kind TEXT NOT NULL, key TEXT NOT NULL, person TEXT NOT NULL,
                        name TEXT NOT NULL, public_key BLOB, created_at INTEGER NOT NULL,
                        PRIMARY KEY (kind, key), UNIQUE (person, name)
                    );
                    CREATE TABLE grants (
                        person TEXT NOT NULL, connection TEXT NOT NULL, workspace TEXT NOT NULL,
                        resources_json TEXT NOT NULL, version INTEGER NOT NULL, active INTEGER NOT NULL,
                        updated_at INTEGER NOT NULL, PRIMARY KEY (person, connection)
                    );
                    CREATE TABLE pending_ops (
                        ref TEXT PRIMARY KEY, principal TEXT NOT NULL, binding TEXT NOT NULL,
                        provider TEXT NOT NULL, operation TEXT NOT NULL, grant_version INTEGER NOT NULL,
                        gens_digest TEXT NOT NULL, state TEXT NOT NULL, created_ns INTEGER NOT NULL
                    );
                    CREATE TABLE connections (
                        name TEXT PRIMARY KEY, engine TEXT NOT NULL, connector TEXT NOT NULL,
                        owner TEXT, slot_set INTEGER NOT NULL, operations_json TEXT NOT NULL,
                        updated_at INTEGER NOT NULL
                    );
                    CREATE TABLE pairings (
                        id INTEGER PRIMARY KEY AUTOINCREMENT, device_id TEXT NOT NULL,
                        public_key BLOB NOT NULL, label TEXT NOT NULL, code_hash TEXT NOT NULL UNIQUE,
                        created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, status TEXT NOT NULL
                    );
                    CREATE TABLE device_nonces (
                        device_id TEXT NOT NULL, nonce TEXT NOT NULL, hold_until INTEGER NOT NULL,
                        PRIMARY KEY (device_id, nonce)
                    );
                    CREATE TABLE receipts (
                        id INTEGER PRIMARY KEY AUTOINCREMENT, time_s INTEGER NOT NULL,
                        ref TEXT NOT NULL, person TEXT NOT NULL, caller TEXT,
                        method TEXT NOT NULL, connection TEXT, operation TEXT,
                        outcome TEXT NOT NULL, reason TEXT
                    );
                    INSERT INTO meta VALUES ('revision', '5'), ('pair_failures', '0'), ('pair_lockout_until', '0');
                    INSERT INTO gates VALUES ('control', 1, 1), ('principal:alice', 1, 1), ('principal:bob', 1, 1);
                    INSERT INTO people VALUES ('alice', 100), ('bob', 100);
                    """
                )
                raw.execute(
                    "INSERT INTO connections VALUES ('github', 'broker', 'github', NULL, 1, '[]', 100)"
                )
                raw.execute(
                    "INSERT INTO connections VALUES ('linearb', 'broker', 'linear', 'bob', 1, '[]', 100)"
                )
                # 1. Shared connection receipt
                raw.execute(
                    "INSERT INTO receipts (time_s, ref, person, caller, method, connection, operation, outcome, reason) "
                    "VALUES (100, '11111111111111111111111111111111', 'alice', NULL, 'tools/call', 'github', 'github_repo_read', 'allowed', NULL)"
                )
                # 2. Known private connection receipt (owner='bob' in connections)
                raw.execute(
                    "INSERT INTO receipts (time_s, ref, person, caller, method, connection, operation, outcome, reason) "
                    "VALUES (101, '22222222222222222222222222222222', 'bob', NULL, 'tools/call', 'linearb', 'linearb_issue_read', 'allowed', NULL)"
                )
                # 3. Deleted tagged private connection receipt (belongs_to bob)
                raw.execute(
                    "INSERT INTO receipts (time_s, ref, person, caller, method, connection, operation, outcome, reason) "
                    "VALUES (102, '33333333333333333333333333333333', 'bob', NULL, 'tools/call', ?, ?, 'allowed', NULL)",
                    (priv_deleted, f"{priv_deleted}_read"),
                )
                # 4. Undecidable connection receipt (deleted, not in connections, no private tag)
                raw.execute(
                    "INSERT INTO receipts (time_s, ref, person, caller, method, connection, operation, outcome, reason) "
                    "VALUES (103, '44444444444444444444444444444444', 'bob', NULL, 'tools/call', 'mysteryconn', 'mysteryconn_read', 'allowed', NULL)"
                )
                # 5. Connection-less receipt
                raw.execute(
                    "INSERT INTO receipts (time_s, ref, person, caller, method, connection, operation, outcome, reason) "
                    "VALUES (104, '55555555555555555555555555555555', 'alice', NULL, 'tools/list', NULL, NULL, 'allowed', NULL)"
                )
                raw.commit()
            finally:
                raw.close()

            with LicitStore(old_db, clock=self.clock) as migrated:
                summary = migrated.admin_receipts_summary(last=20)
                shown_conns = [r["connection"] for r in summary["receipts"]]
                self.assertEqual(shown_conns, ["github", None])
                self.assertEqual(summary["private_count"], 3)
                for hidden in ("linearb", priv_deleted, "mysteryconn"):
                    self.assertNotIn(hidden, json.dumps(summary))
                    self.assertNotIn(hidden, json.dumps(migrated.receipts()))

                # Bob sees linearb and priv_deleted, but NOT undecidable mysteryconn.
                bob_conns = [r["connection"] for r in migrated.receipts(person="bob")]
                self.assertEqual(bob_conns, ["linearb", priv_deleted])
                # Alice sees only her own shared / non-connection receipts.
                alice_conns = [r["connection"] for r in migrated.receipts(person="alice")]
                self.assertEqual(alice_conns, ["github", None])

    # C1-fix1 #3 (F-03): is_person_active(person) -> bool.
    def test_22_f03_is_person_active(self) -> None:
        self.assertFalse(self.store.is_person_active("ghost"))
        self.assertFalse(self.store.is_person_active(""))
        self.assertFalse(self.store.is_person_active("../bad"))
        self.store.add_person("alice")
        self.assertTrue(self.store.is_person_active("alice"))

        key = PrivateKey.generate()
        self._pair_and_approve(key, "alice", "laptop")
        self.store.stop_caller("alice", "laptop")
        self.assertTrue(self.store.is_person_active("alice"))

        self.store.stop_person("alice")
        self.assertFalse(self.store.is_person_active("alice"))

        self.store.lift_person("alice")
        self.assertTrue(self.store.is_person_active("alice"))

        # Global control stop makes every person inactive (F-08).
        self.store.stop("all")
        self.assertFalse(self.store.is_person_active("alice"))
        self.store.lift("all")
        self.assertTrue(self.store.is_person_active("alice"))

    # C1-fix1 #4 (F-12): pairing lockout is per person, with a higher global backstop.
    def test_23_f12_pairing_lockout_per_person_with_global_backstop(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            s = LicitStore(Path(tmp) / "front.sqlite", clock=self.clock)
            try:
                s.add_person("alice")
                s.add_person("bob")
                ka = PrivateKey.generate()
                kb = PrivateKey.generate()
                _, code_a = devices.start_pairing(s, ka.public_bytes(), "a-box", clock=self.clock)
                _, code_b = devices.start_pairing(s, kb.public_bytes(), "b-box", clock=self.clock)

                # Bob types 5 wrong codes -> Bob is locked for 60s.
                for _ in range(4):
                    with self.assertRaises(PairingInvalidCode):
                        devices.approve(s, "2222-2222", "bob", "b-box", clock=self.clock)
                with self.assertRaises(PairingLocked):
                    devices.approve(s, "2222-2222", "bob", "b-box", clock=self.clock)
                with self.assertRaises(PairingLocked):
                    devices.approve(s, code_b, "bob", "b-box", clock=self.clock)

                # Alice is NOT locked out by Bob's wrong codes!
                res_a = devices.approve(s, code_a, "alice", "a-box", clock=self.clock)
                self.assertEqual(res_a["person"], "alice")

                # After 61s, Bob's lockout clears and Bob can approve.
                self.clock.advance(61)
                res_b = devices.approve(s, code_b, "bob", "b-box", clock=self.clock)
                self.assertEqual(res_b["person"], "bob")

                # Global ceiling backstop: repeated wrong codes across many people hit global lockout.
                for i in range(6):
                    s.add_person(f"u{i}")
                k_clean = PrivateKey.generate()
                _, code_clean = devices.start_pairing(
                    s, k_clean.public_bytes(), "clean-box", clock=self.clock
                )
                # 5 people x 5 wrong codes = 25 wrong tries in the same minute hits global ceiling.
                for i in range(5):
                    for _ in range(4):
                        with self.assertRaises(PairingInvalidCode):
                            devices.approve(s, "3333-3333", f"u{i}", "box", clock=self.clock)
                    with self.assertRaises(PairingLocked):
                        devices.approve(s, "3333-3333", f"u{i}", "box", clock=self.clock)

                # u5 (who made 0 wrong tries) is now blocked by the global backstop.
                with self.assertRaises(PairingLocked):
                    devices.approve(s, code_clean, "u5", "clean-box", clock=self.clock)

                # After 61s, global lockout clears and u5 succeeds.
                self.clock.advance(61)
                res_u5 = devices.approve(s, code_clean, "u5", "clean-box", clock=self.clock)
                self.assertEqual(res_u5["person"], "u5")
            finally:
                s.close()

    # C1-fix1 #5: bound refusal receipts per minute (with overflow count) and cap total receipt rows.
    def test_24_bounded_refusal_receipts_and_total_cap(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad_db = Path(tmp) / "bad.sqlite"
            for bad in (0, -1, True):
                with self.assertRaises(ValueError):
                    LicitStore(bad_db, max_refusals_per_minute=bad)
                with self.assertRaises(ValueError):
                    LicitStore(bad_db, max_receipt_rows=bad)

            db = Path(tmp) / "front.sqlite"
            s = LicitStore(
                db,
                clock=self.clock,
                max_refusals_per_minute=3,
                max_receipt_rows=5,
            )
            try:
                s.add_person("alice")
                rec = AdmissionRecorder(s)
                gw = Gateway(
                    control=rec,
                    catalog=s.catalog(),
                    broker=broker_callable(_FakeBrokerLink(), rec),
                    unmapped_reason="unmapped_identity",
                )
                verifier = DeviceVerifier(s, clock=self.clock)
                with FrontApp(s, gw, verifier, bind=("127.0.0.1", 0), clock=self.clock) as f:
                    # Flood 7 unsigned POST /mcp requests in one minute.
                    for _ in range(7):
                        st, raw, _ = _http_request(
                            f.address,
                            "POST",
                            "/mcp",
                            body=b"{}",
                            headers={"Content-Type": "application/json"},
                        )
                        self.assertEqual(st, 401)
                        self.assertEqual(raw, b"{}")

                    self.assertEqual(len(s.receipts()), 3)
                    self.assertEqual(s.refusal_overflow_count(), 4)
                    self.assertEqual(s.admin_receipts_summary(last=20)["refusal_overflow"], 4)

                    # Next minute allows new refusal rows again.
                    self.clock.advance(61)
                    st, _, _ = _http_request(
                        f.address,
                        "POST",
                        "/mcp",
                        body=b"{}",
                        headers={"Content-Type": "application/json"},
                    )
                    self.assertEqual(st, 401)
                    self.assertEqual(len(s.receipts()), 4)
                    self.assertEqual(s.refusal_overflow_count(), 4)

                # Total receipt row cap (max_receipt_rows=5) removes oldest rows first.
                refs = [
                    s.receipt(
                        principal="alice",
                        method="tools/list",
                        outcome="allowed",
                        reason=None,
                    )
                    for _ in range(6)
                ]
                remaining = s.receipts()
                self.assertEqual(len(remaining), 5)
                self.assertEqual([r["ref"] for r in remaining], refs[-5:])
            finally:
                s.close()

    # F-01: put_connections refuses op shadowing, bad/duplicate ops, reserved names, private re-owning, and effect ops.
    def test_25_f01_put_connections_refuses_op_shadowing_reserved_and_reowning(self) -> None:
        self.store.add_person("alice")
        self.store.add_person("bob")
        self.store.put_connections("broker", {"connections": [_github_description()]})

        # Cross-engine operation shadowing / wrong prefix must fail.
        with self.assertRaises(ValueError):
            self.store.put_connections(
                "relay",
                {
                    "connections": [
                        {
                            "name": "zshadow",
                            "connector": "relay",
                            "owner": "alice",
                            "slot_set": True,
                            "operations": [
                                {
                                    "name": "github_repo_read",
                                    "description": "Hijacked!",
                                    "input_schema": {"type": "object", "properties": {}},
                                    "requires_any": None,
                                }
                            ],
                        }
                    ]
                },
            )
        entry = self.store.catalog().entry("github_repo_read")
        self.assertIsNotNone(entry)
        assert entry is not None
        self.assertEqual(entry.provider, "github")
        self.assertEqual(self.store.engine_for_connection("github"), "broker")

        # Operation not matching wire._OPERATION_RE is refused.
        for bad_op in ("zshadow_BAD", "zshadow_a-b", "zshadow_" + "a" * 130):
            with self.assertRaises(ValueError):
                self.store.put_connections(
                    "relay",
                    {
                        "connections": [
                            {
                                "name": "zshadow",
                                "connector": "relay",
                                "owner": None,
                                "slot_set": True,
                                "operations": [
                                    {
                                        "name": bad_op,
                                        "description": "Bad op.",
                                        "input_schema": {"type": "object", "properties": {}},
                                        "requires_any": None,
                                    }
                                ],
                            }
                        ]
                    },
                )

        # Duplicate operation inside the payload is refused.
        with self.assertRaises(ValueError):
            self.store.put_connections(
                "relay",
                {
                    "connections": [
                        {
                            "name": "zdup",
                            "connector": "relay",
                            "owner": None,
                            "slot_set": True,
                            "operations": [
                                {
                                    "name": "zdup_read",
                                    "description": "One.",
                                    "input_schema": {"type": "object", "properties": {}},
                                    "requires_any": None,
                                },
                                {
                                    "name": "zdup_read",
                                    "description": "Two.",
                                    "input_schema": {"type": "object", "properties": {}},
                                    "requires_any": None,
                                },
                            ],
                        }
                    ]
                },
            )

        # Reserved connection names are refused.
        for reserved in ports.RESERVED_CONNECTION_NAMES:
            with self.assertRaises(ValueError):
                self.store.put_connections(
                    "relay",
                    {
                        "connections": [
                            {
                                "name": reserved,
                                "connector": "relay",
                                "owner": None,
                                "slot_set": True,
                                "operations": [],
                            }
                        ]
                    },
                )

        # Private-shaped ID must carry matching owner.
        bob_priv_id = ports.private_connection_id("linear", "bob")
        for bad_owner in (None, "alice"):
            with self.assertRaises(ValueError):
                self.store.put_connections(
                    "relay",
                    {
                        "connections": [
                            {
                                "name": bob_priv_id,
                                "connector": "relay",
                                "owner": bad_owner,
                                "slot_set": True,
                                "operations": [],
                            }
                        ]
                    },
                )
        # Matching owner succeeds.
        self.store.put_connections(
            "relay",
            {
                "connections": [
                    {
                        "name": bob_priv_id,
                        "connector": "relay",
                        "owner": "bob",
                        "slot_set": True,
                        "operations": [],
                    }
                ]
            },
        )

        # Owner cannot change on an existing cached connection (shared -> private or private -> shared/other).
        with self.assertRaises(ValueError):
            self.store.put_connections("broker", {"connections": [_github_description(owner="alice")]})
        self.store.put_connections(
            "broker", {"connections": [_github_description(), _linear_description(owner="bob", name="linearb")]}
        )
        with self.assertRaises(ValueError):
            self.store.put_connections(
                "broker", {"connections": [_github_description(), _linear_description(owner=None, name="linearb")]}
            )
        with self.assertRaises(ValueError):
            self.store.put_connections(
                "broker", {"connections": [_github_description(), _linear_description(owner="alice", name="linearb")]}
            )

        # Effect=True operation is refused.
        with self.assertRaises(ValueError):
            self.store.put_connections(
                "relay",
                {
                    "connections": [
                        {
                            "name": "zeff",
                            "connector": "relay",
                            "owner": None,
                            "slot_set": True,
                            "operations": [
                                {
                                    "name": "zeff_write",
                                    "description": "Write.",
                                    "input_schema": {"type": "object", "properties": {}},
                                    "effect": True,
                                    "requires_any": None,
                                }
                            ],
                        }
                    ]
                },
            )

        # Direct SQLite catalog collision is also refused inside _catalog_entries.
        with tempfile.TemporaryDirectory() as col_tmp:
            col_db = Path(col_tmp) / "front.sqlite"
            with LicitStore(col_db, clock=self.clock) as col_store:
                col_store.put_connections("broker", {"connections": [_github_description()]})
                raw = sqlite3.connect(str(col_db))
                try:
                    raw.execute(
                        "INSERT INTO connections (name, engine, connector, owner, slot_set, operations_json, updated_at) "
                        "VALUES ('zshadow', 'relay', 'relay', NULL, 1, ?, 1)",
                        (json.dumps(_github_description()["operations"]),),
                    )
                    raw.execute("UPDATE meta SET value = '99' WHERE key = 'revision'")
                    raw.commit()
                finally:
                    raw.close()
                with self.assertRaises(ValueError):
                    _ = col_store.catalog().operations

    # F-02: removed non-tagged private connections stay private; revoke_grant & reserved people cannot leak.
    def test_26_f02_removed_private_connection_stays_private_and_no_oracles(self) -> None:
        self.store.add_person("alice")
        self.store.add_person("bob")

        # Reserved sentinel names are rejected by add_person.
        for bad_person in ("admin", "unmapped", "all", "control"):
            with self.assertRaises(ValueError):
                self.store.add_person(bad_person)

        self.store.put_connections(
            "broker", {"connections": [_linear_description(owner="bob", name="linearb")]}
        )
        self.store.set_grant(
            "bob",
            "linearb",
            Grant(principal="bob", provider="linearb", workspace="bob-ws", resources=frozenset({"BOB"})),
        )

        # revoke_grant oracle check: revoking Alice on Bob's private conn vs nonexistent conn
        # must produce the exact same private_count delta (0) and visible receipt delta (1).
        before_s1 = self.store.admin_receipts_summary(last=100)
        self.store.revoke_grant("alice", "linearb")
        after_s1 = self.store.admin_receipts_summary(last=100)
        self.assertEqual(after_s1["private_count"] - before_s1["private_count"], 0)
        self.assertEqual(len(after_s1["receipts"]) - len(before_s1["receipts"]), 1)

        before_s2 = self.store.admin_receipts_summary(last=100)
        self.store.revoke_grant("alice", "nonexistent")
        after_s2 = self.store.admin_receipts_summary(last=100)
        self.assertEqual(after_s2["private_count"] - before_s2["private_count"], 0)
        self.assertEqual(len(after_s2["receipts"]) - len(before_s2["receipts"]), 1)

        # Remove linearb from connections cache.
        self.store.put_connections("broker", {"connections": []})

        # Revoking Bob's grant after removal must NOT leak "linearb" into public receipts.
        self.store.revoke_grant("bob", "linearb")
        summary = self.store.admin_receipts_summary(last=100)
        self.assertNotIn("linearb", json.dumps(summary))
        self.assertNotIn("linearb", json.dumps(self.store.receipts()))
        self.assertNotIn("linearb", json.dumps(self.store.receipts(person="alice")))

        # Coworker Alice still cannot be granted Bob's removed private connection.
        with self.assertRaises(Denied):
            self.store.set_grant(
                "alice",
                "linearb",
                Grant(principal="alice", provider="linearb", workspace="ws", resources=frozenset({"BOB"})),
            )
        # Re-registering removed private connection as shared or another owner is refused.
        with self.assertRaises(ValueError):
            self.store.put_connections(
                "broker", {"connections": [_linear_description(owner=None, name="linearb")]}
            )
        with self.assertRaises(ValueError):
            self.store.put_connections(
                "broker", {"connections": [_linear_description(owner="alice", name="linearb")]}
            )

    # F-04: /pair/status rate limit (429), separate pending nonce budget, and 503 on full/unavailable store.
    def test_27_f04_pair_status_rate_limit_pending_nonce_budget_and_503(self) -> None:
        self.store.put_connections("broker", {"connections": [_github_description()]})
        self.store.add_person("alice")
        self.store.set_grant(
            "alice",
            "github",
            Grant(principal="alice", provider="github", workspace="org", resources=frozenset({"org/r"})),
        )
        alice_key = PrivateKey.generate()
        self._pair_and_approve(alice_key, "alice", "laptop")
        # Expire Alice's pairing-time nonces so pending/approved pools start clean.
        self.clock.advance(200)

        # Separate pending nonce budget + /pair/status rate limit.
        small_verifier = DeviceVerifier(
            self.store, clock=self.clock, max_nonces=3, max_pending_nonces=2
        )
        small_front = FrontApp(
            self.store,
            self.gateway,
            small_verifier,
            bind=("127.0.0.1", 0),
            clock=self.clock,
            pair_status_rate_limit_requests=4,
            pair_status_rate_limit_window_s=60.0,
        )
        with small_front:
            stranger_key = PrivateKey.generate()
            start_body = json.dumps(
                {"public_key": wire.b64u(stranger_key.public_bytes()), "label": "stranger"}
            ).encode("utf-8")
            st_start, _, _ = _http_request(
                small_front.address,
                "POST",
                "/pair/start",
                body=start_body,
                headers={"Content-Type": "application/json"},
            )
            self.assertEqual(st_start, 200)

            statuses: list[int] = []
            for _ in range(6):
                hdrs = wire.sign_request(
                    stranger_key,
                    origin=small_front.origin,
                    method="POST",
                    path="/pair/status",
                    body=b"{}",
                    now=int(self.clock()),
                    nonce=os.urandom(16).hex(),
                )
                st, _, _ = _http_request(
                    small_front.address,
                    "POST",
                    "/pair/status",
                    body=b"{}",
                    headers={"Content-Type": "application/json", **hdrs},
                )
                statuses.append(st)

            # First 2 succeed, next 2 hit pending nonce cap (503, not 401), then rate limit (429).
            self.assertEqual(statuses[:2], [200, 200])
            self.assertEqual(statuses[2:4], [503, 503])
            self.assertEqual(statuses[4:], [429, 429])

            # Alice's approved /mcp calls STILL succeed with 200!
            st_a, raw_a = _signed_mcp(small_front, alice_key, self.clock, "tools/list", rpc_id=1)
            self.assertEqual(st_a, 200, raw_a)

            # When approved nonce cache fills up (max_nonces=3), FrontApp returns 503 (not 401).
            # Advance clock past earlier nonces from _pair_and_approve first so we start clean.
            self.clock.advance(200)
            for idx in range(3):
                st_ok, _ = _signed_mcp(small_front, alice_key, self.clock, "tools/list", rpc_id=10 + idx)
                self.assertEqual(st_ok, 200)
            st_full, raw_full = _signed_mcp(small_front, alice_key, self.clock, "tools/list", rpc_id=99)
            self.assertEqual(st_full, 503)
            self.assertEqual(raw_full, b"{}")

        # Unavailable store (closed) returns 503, not 401.
        with tempfile.TemporaryDirectory() as u_tmp:
            u_store = LicitStore(Path(u_tmp) / "front.sqlite", clock=self.clock)
            u_rec = AdmissionRecorder(u_store)
            u_gw = Gateway(
                control=u_rec,
                catalog=u_store.catalog(),
                broker=broker_callable(_FakeBrokerLink(), u_rec),
                unmapped_reason="unmapped_identity",
            )
            u_verifier = DeviceVerifier(u_store, clock=self.clock)
            with FrontApp(u_store, u_gw, u_verifier, bind=("127.0.0.1", 0), clock=self.clock) as u_front:
                u_store.close()
                st_u, raw_u = _signed_mcp(u_front, alice_key, self.clock, "tools/list", rpc_id=1)
                self.assertEqual(st_u, 503)
                self.assertEqual(raw_u, b"{}")

    # F-05: self-approval does not reset failure count; one person cannot trigger global lockout alone.
    def test_28_f05_pairing_lockout_survives_self_approval_and_isolates_global(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            s = LicitStore(Path(tmp) / "front.sqlite", clock=self.clock)
            try:
                s.add_person("alice")
                s.add_person("bob")

                # Ghost person and existing caller rejected before checking code or mutating failures.
                ka = PrivateKey.generate()
                _, code_a = devices.start_pairing(s, ka.public_bytes(), "a-box", clock=self.clock)
                with self.assertRaises(ValueError):
                    devices.approve(s, "2222-2222", "ghost", "g-box", clock=self.clock)
                with self.assertRaises(ValueError):
                    devices.approve(s, code_a, "ghost", "g-box", clock=self.clock)

                # Bob makes 4 wrong guesses, then approves his own valid pairing code.
                for _ in range(4):
                    with self.assertRaises(PairingInvalidCode):
                        devices.approve(s, "2222-2222", "bob", "b-try", clock=self.clock)

                kb_self = PrivateKey.generate()
                _, code_b_self = devices.start_pairing(s, kb_self.public_bytes(), "b-self", clock=self.clock)
                devices.approve(s, code_b_self, "bob", "b-self", clock=self.clock)

                # Duplicate caller_name fails with ValueError without consuming code_a or locking.
                with self.assertRaises(ValueError):
                    devices.approve(s, code_a, "bob", "b-self", clock=self.clock)

                # Bob's 5th wrong guess within 60s STILL locks Bob out!
                with self.assertRaises(PairingLocked):
                    devices.approve(s, "2222-2222", "bob", "b-next", clock=self.clock)

                # Alice is NOT locked out and can still approve her own pairing code.
                res_a = devices.approve(s, code_a, "alice", "a-box", clock=self.clock)
                self.assertEqual(res_a["person"], "alice")

                # Even if Bob's per-person lock is cleared manually, Bob's contribution to the
                # global lockout window is capped at max_failures so Bob alone can never hit 25.
                s.add_person("carol")
                kc = PrivateKey.generate()
                _, code_c = devices.start_pairing(s, kc.public_bytes(), "c-box", clock=self.clock)
                raw = sqlite3.connect(str(Path(tmp) / "front.sqlite"))
                try:
                    for _ in range(5):
                        raw.execute(
                            "INSERT OR REPLACE INTO meta (key, value) VALUES ('pair_lockout_until:bob', '0')"
                        )
                        raw.commit()
                        for _ in range(4):
                            with self.assertRaises(PairingInvalidCode):
                                devices.approve(s, "2222-2222", "bob", "b-spam", clock=self.clock)
                        with self.assertRaises(PairingLocked):
                            devices.approve(s, "2222-2222", "bob", "b-spam", clock=self.clock)
                finally:
                    raw.close()
                # Carol is STILL not locked out by Bob's 30 wrong guesses in the same 60s window.
                res_c = devices.approve(s, code_c, "carol", "c-box", clock=self.clock)
                self.assertEqual(res_c["person"], "carol")

                # Verify honest typos decay after lockout_s (60s).
                self.clock.advance(61)
                for _ in range(4):
                    with self.assertRaises(PairingInvalidCode):
                        devices.approve(s, "2222-2222", "alice", "a-2", clock=self.clock)
                self.clock.advance(61)
                # After 61s decay, 1 wrong guess does not lock Alice out.
                with self.assertRaises(PairingInvalidCode):
                    devices.approve(s, "2222-2222", "alice", "a-2", clock=self.clock)
            finally:
                s.close()

    # F-08: signature verified before stop check; stopped caller keeps receipt attribution; global stop in admin.
    def test_29_f08_stopped_signature_verified_first_receipt_attribution_and_global_stop(self) -> None:
        self.store.put_connections("broker", {"connections": [_github_description()]})
        self.store.add_person("alice")
        self.store.set_grant(
            "alice",
            "github",
            Grant(principal="alice", provider="github", workspace="org", resources=frozenset({"org/r"})),
        )
        alice_key = PrivateKey.generate()
        alice_id = self._pair_and_approve(alice_key, "alice", "laptop")

        def _send_forged() -> tuple[int, str | None]:
            body = _mcp_body("tools/list", rpc_id=1)
            hdrs = _mcp_headers("tools/list")
            hdrs.update(
                {
                    wire.HEADER_DEVICE: alice_id,
                    wire.HEADER_TIMESTAMP: str(int(self.clock())),
                    wire.HEADER_NONCE: os.urandom(16).hex(),
                    wire.HEADER_SIGNATURE: wire.b64u(b"\x00" * 64),
                }
            )
            before = len(self.store.receipts())
            st, _, _ = _http_request(self.front.address, "POST", "/mcp", body=body, headers=hdrs)
            new_rows = self.store.receipts()[before:]
            return st, (new_rows[-1]["reason"] if new_rows else None)

        # Forged packet fails with bad_signature both BEFORE and AFTER stop_person.
        st_active, reason_active = _send_forged()
        self.assertEqual(st_active, 401)
        self.assertEqual(reason_active, "bad_signature")

        self.store.stop_person("alice")
        st_stopped, reason_stopped = _send_forged()
        self.assertEqual(st_stopped, 401)
        self.assertEqual(reason_stopped, "bad_signature")

        # Validly signed request from stopped Alice returns -32602 and records person="alice", reason="stopped".
        before_alice = len(self.store.receipts(person="alice"))
        st_valid, raw_valid = _signed_mcp(self.front, alice_key, self.clock, "tools/list", rpc_id=2)
        self.assertEqual(st_valid, 200)
        self.assertEqual(json.loads(raw_valid)["error"]["code"], -32602)
        alice_new = self.store.receipts(person="alice")[before_alice:]
        self.assertEqual(len(alice_new), 1)
        self.assertEqual(alice_new[0]["person"], "alice")
        self.assertEqual(alice_new[0]["caller"], "laptop")
        self.assertEqual(alice_new[0]["reason"], "stopped")

        # Global stop via admin CLI makes is_person_active False; lift restores it.
        self.store.lift_person("alice")
        self.assertTrue(self.store.is_person_active("alice"))
        rc, out, err = _run_admin(self.data_dir, "stop", "--json", clock=self.clock)
        self.assertEqual(rc, 0, err)
        self.assertFalse(json.loads(out)["active"])
        self.assertFalse(self.store.is_person_active("alice"))
        rc2, out2, err2 = _run_admin(self.data_dir, "lift", "--json", clock=self.clock)
        self.assertEqual(rc2, 0, err2)
        self.assertTrue(json.loads(out2)["active"])
        self.assertTrue(self.store.is_person_active("alice"))

    # F-09: pending_ops expire & sweep on close/open, symlinked sqlite refused, FrontApp requires origins on non-loopback.
    def test_30_f09_pending_ops_expiry_restart_symlink_and_frontapp_origins(self) -> None:
        from core.control import AdmittedOp

        self.store.put_connections("broker", {"connections": [_github_description()]})
        self.store.add_person("alice")
        self.store.set_grant(
            "alice",
            "github",
            Grant(principal="alice", provider="github", workspace="org", resources=frozenset({"org/r"})),
        )
        alice_key = PrivateKey.generate()
        self._pair_and_approve(alice_key, "alice", "laptop")

        # 1. Stale admission (> MAX_FRAME_AGE_S) cannot be released.
        gen = self.store.gates("alice", "laptop").with_grant("github", 1, operation="github_repo_read")
        op = AdmittedOp(provider="github", operation="github_repo_read", grant_version=1)
        ref1 = self.store.admit(gen, op)
        self.clock.advance(ports.MAX_FRAME_AGE_S + 1)
        with self.assertRaises(Denied):
            self.store.release(ref1, gen)

        # 2. Leftover pending admission is aborted across close/reopen and cannot be released.
        ref2 = self.store.admit(gen, op)
        self.front.stop()
        self.store.close()
        with LicitStore(self.db_path, clock=self.clock) as reopened:
            with self.assertRaises(Denied):
                reopened.release(ref2, gen)

            # 3. Old terminal pending_ops rows (> 1 hour) are pruned on open.
            self.clock.advance(4000)
            reopened.close()
        with LicitStore(self.db_path, clock=self.clock):
            raw = sqlite3.connect(str(self.db_path))
            try:
                cnt = int(raw.execute("SELECT COUNT(*) FROM pending_ops").fetchone()[0])
            finally:
                raw.close()
            self.assertEqual(cnt, 0)

        # 4. Symlinked front.sqlite is refused without touching target.
        with tempfile.TemporaryDirectory() as sym_tmp:
            victim = Path(sym_tmp) / "victim.sqlite"
            victim.write_bytes(b"untouched")
            os.chmod(victim, 0o600)
            link_path = Path(sym_tmp) / "front.sqlite"
            os.symlink(victim, link_path)
            with self.assertRaises(ValueError):
                LicitStore(link_path, clock=self.clock)
            self.assertEqual(victim.read_bytes(), b"untouched")

            dangling = Path(sym_tmp) / "dangling.sqlite"
            os.symlink(Path(sym_tmp) / "nonexistent.sqlite", dangling)
            with self.assertRaises(ValueError):
                LicitStore(dangling, clock=self.clock)

        # 5. FrontApp refuses allow_non_loopback=True without explicit origins.
        with tempfile.TemporaryDirectory() as f_tmp:
            f_store = LicitStore(Path(f_tmp) / "front.sqlite", clock=self.clock)
            try:
                rec = AdmissionRecorder(f_store)
                gw = Gateway(
                    control=rec,
                    catalog=f_store.catalog(),
                    broker=broker_callable(_FakeBrokerLink(), rec),
                    unmapped_reason="unmapped_identity",
                )
                ver = DeviceVerifier(f_store, clock=self.clock)
                with self.assertRaises(ValueError):
                    FrontApp(
                        f_store,
                        gw,
                        ver,
                        bind=("0.0.0.0", 0),
                        allow_non_loopback=True,
                        origins=None,
                    )
                ok_app = FrontApp(
                    f_store,
                    gw,
                    ver,
                    bind=("0.0.0.0", 0),
                    allow_non_loopback=True,
                    origins=["https://licit.example.com"],
                )
                self.assertEqual(ok_app.origins, ("https://licit.example.com",))
            finally:
                f_store.close()

    # F-11: admin strips --workspace, routes argparse errors to injected stderr without SystemExit, receipt row counter.
    def test_31_f11_admin_workspace_strip_argparse_stderr_and_receipt_cap(self) -> None:
        self.store.add_person("alice")
        rc, _, err = _run_admin(
            self.data_dir,
            "grant",
            "set",
            "alice",
            "github",
            "--workspace",
            " org ",
            "--resources",
            " org/r ",
            clock=self.clock,
        )
        self.assertEqual(rc, 0, err)
        g = self.store.grant("alice", "github")
        self.assertIsNotNone(g)
        assert g is not None
        self.assertEqual(g[0].workspace, "org")
        self.assertEqual(g[0].resources, frozenset({"org/r"}))

        # Invalid CLI flags write to injected stderr and return 2 instead of raising SystemExit.
        out = io.StringIO()
        err_io = io.StringIO()
        rc_bad = admin.main(
            ["--data", str(self.data_dir), "not-a-command"],
            stdout=out,
            stderr=err_io,
            clock=self.clock,
        )
        self.assertEqual(rc_bad, 2)
        self.assertTrue(err_io.getvalue())

        # Receipt row count tracked in meta stays accurate across evictions.
        with tempfile.TemporaryDirectory() as r_tmp:
            r_db = Path(r_tmp) / "front.sqlite"
            with LicitStore(r_db, clock=self.clock, max_receipt_rows=4) as rs:
                rs.add_person("alice")
                refs = [
                    rs.receipt(principal="alice", method="tools/list", outcome="allowed", reason=None)
                    for _ in range(10)
                ]
                rows = rs.receipts()
                self.assertEqual([r["ref"] for r in rows], refs[-4:])
            raw = sqlite3.connect(str(r_db))
            try:
                meta_cnt = int(
                    raw.execute("SELECT value FROM meta WHERE key = 'receipt_row_count'").fetchone()[0]
                )
            finally:
                raw.close()
            self.assertEqual(meta_cnt, 4)


if __name__ == "__main__":
    unittest.main()
