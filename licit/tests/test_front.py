"""Tests for the Licit front: store, devices, HTTP front, and admin CLI."""

from __future__ import annotations

import http.client
import io
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

from connectors.base import Denied, Grant
from core.mcp import Gateway
from licit import admin, devices, wire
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

        # Stop laptop only.
        rc, _, err = _run_admin(
            self.data_dir, "caller", "stop", "laptop", "--person", "alice", clock=self.clock
        )
        self.assertEqual(rc, 0, err)

        self.assertIsNone(self.store.resolve(Caller(kind="device", key=dev_a)))
        self.assertEqual(self.store.resolve(Caller(kind="device", key=dev_b)), ("alice", "cli"))
        self.assertEqual(_signed_mcp(self.front, key_a, self.clock, "tools/list")[0], 401)
        self.assertEqual(_signed_mcp(self.front, key_b, self.clock, "tools/list")[0], 200)

        # Stop person alice -> both refused.
        rc, _, err = _run_admin(self.data_dir, "person", "stop", "alice", clock=self.clock)
        self.assertEqual(rc, 0, err)
        self.assertIsNone(self.store.resolve(Caller(kind="device", key=dev_a)))
        self.assertIsNone(self.store.resolve(Caller(kind="device", key=dev_b)))
        self.assertEqual(_signed_mcp(self.front, key_a, self.clock, "tools/list")[0], 401)
        self.assertEqual(_signed_mcp(self.front, key_b, self.clock, "tools/list")[0], 401)

        # Lift person alice -> cli works again, laptop still stopped.
        rc, _, err = _run_admin(self.data_dir, "person", "lift", "alice", clock=self.clock)
        self.assertEqual(rc, 0, err)
        self.assertEqual(_signed_mcp(self.front, key_b, self.clock, "tools/list")[0], 200)
        self.assertEqual(_signed_mcp(self.front, key_a, self.clock, "tools/list")[0], 401)

        # Lift laptop -> laptop works again.
        rc, _, err = _run_admin(
            self.data_dir, "caller", "lift", "laptop", "--person", "alice", clock=self.clock
        )
        self.assertEqual(rc, 0, err)
        self.assertEqual(_signed_mcp(self.front, key_a, self.clock, "tools/list")[0], 200)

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

        # F-01: admin receipts without --as bob never prints linearb; shows only a count.
        rc, adm_plain, err = _run_admin(self.data_dir, "receipts", "--last", "20", clock=self.clock)
        self.assertEqual(rc, 0, err)
        self.assertNotIn("linearb", adm_plain)
        self.assertIn("private_receipts\t1", adm_plain)

        rc, adm_json, err = _run_admin(
            self.data_dir, "receipts", "--last", "20", "--json", clock=self.clock
        )
        self.assertEqual(rc, 0, err)
        self.assertNotIn("linearb", adm_json)
        self.assertEqual(json.loads(adm_json)["private_count"], 1)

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
            self.assertIsNone(reopened.resolve(Caller(kind="device", key=dev_bob)))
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

    # 12. Constructors refuse non-loopback bind without allow_non_loopback=True.
    def test_12_non_loopback_bind_refused_without_flag(self) -> None:
        for host in ("0.0.0.0", "192.0.2.10", "::", "example.com"):
            with self.assertRaises(ValueError):
                FrontApp(self.store, self.gateway, self.verifier, bind=(host, 0))
        app = FrontApp(
            self.store,
            self.gateway,
            self.verifier,
            bind=("0.0.0.0", 0),
            allow_non_loopback=True,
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
        self.assertEqual(_signed_mcp(self.front, k_alice, self.clock, "tools/list")[0], 401)
        self.assertEqual(_signed_mcp(self.front, k_bob, self.clock, "tools/list")[0], 200)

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


if __name__ == "__main__":
    unittest.main()
