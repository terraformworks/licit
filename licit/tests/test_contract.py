"""Lead-owned tests for the shared contract: ports, signing, wire and glue.

The F-numbers name findings in the independent design review
(`reviews/licit-design.md`, 16 Dec 2026). Each has a test here that fails
without its fix.
"""

from __future__ import annotations

import json
import os
import stat
import tempfile
import unittest
from pathlib import Path

from connectors.base import Denied, Grant, Invalid, Unavailable
from core.control import AdmittedOp, MemoryControlStore, args_digest
from core.mcp import Gateway, StaticCatalog, StaticCatalogEntry
from connectors.base import Operation
from licit import wire
from licit.glue import AdmissionRecorder, LinkUnavailable, RoutingBrokerLink, broker_callable
from licit.ports import (
    AdmittedFrame,
    BrokerLink,
    BrokerReply,
    Caller,
    Connection,
    belongs_to,
    is_private_id,
    owner_tag,
    private_connection_id,
    valid_connection_name,
    valid_shared_name,
    valid_slot,
)
from licit.signing import (
    HAVE_CRYPTO,
    KEY_ID_HEX,
    PrivateKey,
    key_id,
    load_private_key,
    save_private_key,
    verify,
)

NOW = 1_797_400_000
REF = "0123456789abcdef0123456789abcdef"
NONCE = "ab" * 16
ORIGIN = "https://licit.example.com"


def _grant(principal: str = "alice", provider: str = "github") -> Grant:
    return Grant(
        principal=principal,
        provider=provider,
        workspace="acme",
        resources=frozenset({"acme/tacit"}),
    )


def _frame(**over) -> AdmittedFrame:
    base = dict(
        op_ref=REF,
        principal="alice",
        operation="github_repo_read",
        arguments={"repo": "acme/tacit"},
        grant=_grant(),
        grant_version=1,
    )
    base.update(over)
    return AdmittedFrame(**base)


class PortsTest(unittest.TestCase):
    def test_names(self):
        self.assertTrue(valid_slot("github-shared"))
        for bad in ("", "../x", "A", "a/b", "a_b", "a" * 64, None, 3):
            self.assertFalse(valid_slot(bad), bad)
        self.assertTrue(valid_connection_name("linear2"))
        for bad in ("my_linear", "my-linear", "Linear", "", "1x"):
            self.assertFalse(valid_connection_name(bad), bad)
        # Front-side review F-03: a connection may not take one of the door's own words.
        for reserved in ("licit", "tfw", "tools", "search", "whoami", "call", "help", "connect"):
            self.assertFalse(valid_connection_name(reserved), reserved)
            with self.assertRaises(ValueError):
                Connection(name=reserved, connector="github", slot="github")
            with self.assertRaises(ValueError):
                private_connection_id(reserved, "alice")

    def test_frame_rejects_mismatched_grant(self):
        with self.assertRaises(ValueError):
            _frame(principal="bob")
        with self.assertRaises(ValueError):
            _frame(op_ref="XYZ")
        with self.assertRaises(ValueError):
            _frame(grant_version=0)
        with self.assertRaises(ValueError):
            _frame(grant_version=True)

    def test_frame_rejects_an_empty_grant(self):
        # F-03: nothing may be signed that the engine would refuse as malformed.
        for workspace, resources in (("", frozenset({"r"})), ("  ", frozenset({"r"})), ("w", frozenset())):
            grant = Grant(principal="alice", provider="linear", workspace=workspace, resources=resources)
            with self.assertRaises(ValueError):
                _frame(grant=grant, operation="linear_list_issues")

    def test_reply_shapes(self):
        self.assertTrue(BrokerReply(ok=True, result={}).ok)
        for bad in (
            dict(ok=True),
            dict(ok=True, result={}, error="denied"),
            dict(ok=True, result={}, message="Unavailable"),
            dict(ok=False),
            dict(ok=False, error="nope"),
            dict(ok=False, error="denied", result={}),
            dict(ok=False, error="unavailable", reason="because"),
            dict(ok=False, error="unavailable", message="the key was abc"),
        ):
            with self.assertRaises(ValueError):
                BrokerReply(**bad)
        self.assertEqual(BrokerReply.unavailable("GitHub rate limited").message, "GitHub rate limited")

    def test_private_connection_is_usable_only_by_owner(self):
        shared = Connection(name="github", connector="github", slot="github")
        private = Connection(name="linearb", connector="linear", slot="linear-bob", owner="bob")
        self.assertTrue(shared.usable_by("alice") and shared.usable_by("bob"))
        self.assertTrue(private.usable_by("bob"))
        self.assertFalse(private.usable_by("alice"))
        with self.assertRaises(ValueError):
            Connection(name="my_linear", connector="linear", slot="x")
        with self.assertRaises(ValueError):
            Caller(kind="root", key="x")

    def test_private_names_never_collide_across_people(self):
        # Relay review B1: a second person asking for a private name that is
        # taken must not be refused, or the refusal tells them it exists.
        alice = private_connection_id("linear", "alice")
        bob = private_connection_id("linear", "bob")
        self.assertNotEqual(alice, bob)
        self.assertEqual(alice, private_connection_id("linear", "alice"))
        for name in (alice, bob):
            self.assertTrue(valid_connection_name(name), name)
            self.assertTrue(is_private_id(name))
            self.assertFalse(valid_shared_name(name))
        self.assertTrue(belongs_to(alice, "alice"))
        self.assertFalse(belongs_to(alice, "bob"))
        self.assertFalse(belongs_to("linear", "alice"))
        self.assertTrue(alice.endswith("x" + owner_tag("alice")))
        self.assertTrue(valid_shared_name("linear") and valid_shared_name("github"))
        longest = "a" * 23
        self.assertTrue(valid_connection_name(private_connection_id(longest, "a-person-with-a-long-name")))
        for bad_name, bad_owner in (("a" * 24, "alice"), ("my_linear", "alice"), ("", "alice"), ("linear", "Alice"), ("linear", "")):
            with self.assertRaises(ValueError):
                private_connection_id(bad_name, bad_owner)
        Connection(name=alice, connector="relay", slot="relay-a", owner="alice")  # fits the type

    def test_connection_ceiling(self):
        # F-11: the engine can cap what any signed frame may ask for.
        capped = Connection(
            name="github",
            connector="github",
            slot="github",
            workspace="acme",
            allowed_resources=frozenset({"acme/tacit", "acme/acme"}),
        )
        self.assertTrue(capped.within_ceiling(_grant()))
        wider = Grant(
            principal="alice",
            provider="github",
            workspace="acme",
            resources=frozenset({"acme/tacit", "acme/payroll"}),
        )
        self.assertFalse(capped.within_ceiling(wider))
        other = Grant(principal="alice", provider="github", workspace="elsewhere", resources=frozenset({"acme/tacit"}))
        self.assertFalse(capped.within_ceiling(other))
        self.assertTrue(Connection(name="github", connector="github", slot="github").within_ceiling(wider))
        for bad in (dict(workspace=" "), dict(allowed_resources=frozenset()), dict(allowed_resources={"a"})):
            with self.assertRaises(ValueError):
                Connection(name="github", connector="github", slot="github", **bad)


@unittest.skipUnless(HAVE_CRYPTO, "needs the pinned cryptography package")
class SigningTest(unittest.TestCase):
    def test_sign_and_verify(self):
        key = PrivateKey.generate()
        sig = key.sign(b"hello")
        self.assertTrue(verify(key.public_bytes(), b"hello", sig))
        self.assertFalse(verify(key.public_bytes(), b"hellp", sig))
        self.assertFalse(verify(PrivateKey.generate().public_bytes(), b"hello", sig))
        self.assertFalse(verify(key.public_bytes(), b"hello", sig[:-1]))
        self.assertFalse(verify(b"", b"hello", sig))
        self.assertFalse(verify(key.public_bytes(), b"hello", b""))
        self.assertNotIn(key.seed().hex(), repr(key))
        self.assertEqual(len(key_id(key.public_bytes())), KEY_ID_HEX)
        self.assertGreaterEqual(KEY_ID_HEX, 32)  # F-15

    def test_key_file_is_private_and_not_overwritten(self):
        key = PrivateKey.generate()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "front.key"
            save_private_key(key, path)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            self.assertEqual(load_private_key(path).public_bytes(), key.public_bytes())
            with self.assertRaises(FileExistsError):
                save_private_key(key, path)
            link = Path(tmp) / "link.key"
            link.symlink_to(path)
            with self.assertRaises(OSError):  # F-15: never follow a symlink to a key
                load_private_key(link)
            with self.assertRaises(PermissionError):
                load_private_key(tmp)
            os.chmod(path, 0o644)
            with self.assertRaises(PermissionError):
                load_private_key(path)


@unittest.skipUnless(HAVE_CRYPTO, "needs the pinned cryptography package")
class FrameTest(unittest.TestCase):
    def setUp(self):
        self.key = PrivateKey.generate()
        self.kid = key_id(self.key.public_bytes())
        self.trusted = {self.kid: self.key.public_bytes()}

    def _open(self, body, *, audience="broker", now=NOW, trusted=None):
        return wire.open_body(
            body, trusted_keys=self.trusted if trusted is None else trusted, audience=audience, now=now
        )

    def _refused(self, reason, body, **kw):
        with self.assertRaises(wire.Refused) as ctx:
            self._open(body, **kw)
        self.assertEqual(ctx.exception.reason, reason)
        return ctx.exception

    def _resign(self, outer, change):
        """Change the payload and sign it again with the trusted key."""
        payload = json.loads(wire.b64u_decode(outer["payload"]))
        change(payload)
        raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
        return json.dumps(
            {**outer, "payload": wire.b64u(raw), "sig": wire.b64u(self.key.sign(wire.FRAME_DOMAIN + raw))}
        ).encode()

    def test_round_trip(self):
        body = wire.seal_op(self.key, _frame(), audience="broker", now=NOW)
        opened = self._open(body)
        self.assertIsInstance(opened, wire.OpenedOp)
        self.assertEqual(opened.frame, _frame())
        self.assertEqual((opened.exp, opened.ref, opened.kid), (NOW + 30, REF, self.kid))

    def test_describe_and_control_round_trip(self):
        body = wire.seal_describe(self.key, audience="relay", now=NOW, nonce=REF)
        opened = self._open(body, audience="relay")
        self.assertIsInstance(opened, wire.OpenedDescribe)
        self.assertEqual(opened.ref, REF)
        # F-03: the front reaches the relay's connect flow through a signed control frame.
        body = wire.seal_control(
            self.key, audience="relay", now=NOW, nonce=REF, action="begin_connect", person="alice",
            params={"target": "linear", "name": "linear", "private": False},
        )
        opened = self._open(body, audience="relay")
        self.assertIsInstance(opened, wire.OpenedControl)
        self.assertEqual((opened.action, opened.person, opened.params["target"]), ("begin_connect", "alice", "linear"))
        self._refused("wrong_audience", body, audience="broker")
        with self.assertRaises(ValueError):
            wire.seal_control(self.key, audience="relay", now=NOW, nonce=REF, action="read_key", person=None, params={})
        with self.assertRaises(ValueError):
            wire.seal_control(self.key, audience="relay", now=NOW, nonce=REF, action="relist", person="Bad Name", params={})
        outer = json.loads(body)
        self._refused("malformed", self._resign(outer, lambda p: p.update(action="read_key")), audience="relay")
        self._refused("args_mismatch", json.dumps({**outer, "args": wire.b64u(b'{"target":"evil"}')}).encode(), audience="relay")

    def test_the_five_bad_frames_of_check_2(self):
        good = wire.seal_op(self.key, _frame(), audience="broker", now=NOW)
        outer = json.loads(good)
        # 1. unsigned
        unsigned = dict(outer)
        del unsigned["sig"]
        self.assertEqual(self._refused("unsigned", json.dumps(unsigned).encode()).kid, self.kid)
        self._refused("unsigned", json.dumps({**outer, "sig": ""}).encode())
        # 2. signed with a wrong key: an unknown key, and a known key id over another key's signature
        other = PrivateKey.generate()
        self._refused("unknown_key", wire.seal_op(other, _frame(), audience="broker", now=NOW))
        payload_bytes = wire.b64u_decode(outer["payload"])
        forged = {**outer, "sig": wire.b64u(other.sign(wire.FRAME_DOMAIN + payload_bytes))}
        self.assertEqual(self._refused("bad_signature", json.dumps(forged).encode()).kid, self.kid)
        # 3. a replay is the ledger's job: the verifier hands back the same ref twice
        self.assertEqual(self._open(good).ref, self._open(good).ref)
        # 4. a valid frame with changed arguments
        changed = {**outer, "args": wire.b64u(b'{"repo":"acme/legal"}')}
        self._refused("args_mismatch", json.dumps(changed).encode())
        # 5. past its 30-second expiry
        self._refused("expired", good, now=NOW + 30)
        self._refused("expired", good, now=NOW - 6)
        self.assertIsNotNone(self._open(good, now=NOW + 29))

    def test_other_refusals(self):
        good = wire.seal_op(self.key, _frame(), audience="broker", now=NOW)
        outer = json.loads(good)
        self._refused("wrong_audience", good, audience="relay")
        self._refused("unknown_key", good, trusted={})
        for junk in (b"", b"{", b"[]", b"x" * (wire.MAX_FRAME_BYTES + 1), b'{"kid":"zz"}'):
            self.assertIsNone(self._refused("malformed", junk).kid)
        self._refused("malformed", json.dumps({**outer, "extra": "1"}).encode())
        self._refused("malformed", json.dumps({**outer, "args": {"repo": "x"}}).encode())
        self._refused("malformed", good.replace(b'{"args"', b'{"args":"","args"', 1))
        # signed, but with a long life
        self._refused("malformed", self._resign(outer, lambda p: p.update(exp=p["iat"] + 3600)))
        # signed, but the person differs from the grant's
        self._refused("malformed", self._resign(outer, lambda p: p.update(principal="bob")))
        # signed, but the outer key id names a different key than the payload
        self._refused("malformed", self._resign(outer, lambda p: p.update(kid="0" * KEY_ID_HEX)))
        # signed, but an empty grant
        self._refused("malformed", self._resign(outer, lambda p: p["grant"].update(resources=[])))
        # a frame signature is not a request signature
        self.assertNotEqual(wire.FRAME_DOMAIN, wire.REQUEST_DOMAIN)

    def test_nothing_nested_is_parsed_before_the_signature(self):
        # F-12: a huge or deep body from a stranger is refused on its flat outer shape or its key.
        stranger = PrivateKey.generate()
        deep = b"[" * 100_000 + b"]" * 100_000
        body = json.dumps(
            {"kid": key_id(stranger.public_bytes()), "payload": wire.b64u(b"{}"), "sig": wire.b64u(b"x" * 64), "args": wire.b64u(deep)}
        ).encode()
        self._refused("unknown_key", body)
        # Even the trusted front can't send arguments nested past the cap.
        nested: dict = {}
        cursor = nested
        for _ in range(wire.MAX_JSON_DEPTH + 2):
            cursor["a"] = {}
            cursor = cursor["a"]
        with self.assertRaises(ValueError):
            wire.seal_op(self.key, _frame(arguments=nested), audience="broker", now=NOW)

    def test_only_plain_json_is_ever_signed(self):
        # F-14: non-string keys and NaN would seal but never open.
        for arguments in ({10: "a", 2: "b"}, {"x": float("nan")}, {"x": float("inf")}, {"x": {1, 2}}, {"x": b"raw"}):
            with self.assertRaises(ValueError):
                wire.seal_op(self.key, _frame(arguments=arguments), audience="broker", now=NOW)
        tricky = {"é": "ü", "n": 1.5, "list": [1, "2", None, True], "nested": {"k": [{}]}}
        opened = self._open(wire.seal_op(self.key, _frame(arguments=tricky), audience="broker", now=NOW))
        self.assertEqual(opened.frame.arguments, tricky)
        self.assertEqual(args_digest(opened.frame.arguments), args_digest(tricky))


@unittest.skipUnless(HAVE_CRYPTO, "needs the pinned cryptography package")
class RequestTest(unittest.TestCase):
    def setUp(self):
        self.key = PrivateKey.generate()
        self.device = key_id(self.key.public_bytes())
        self.headers = wire.sign_request(
            self.key, origin=ORIGIN, method="POST", path="/mcp", body=b"{}", now=NOW, nonce=NONCE
        )

    def _lookup(self, device):
        return self.key.public_bytes() if device == self.device else None

    def _verify(self, headers, *, method="POST", path="/mcp", body=b"{}", now=NOW, lookup=None, origins=(ORIGIN,)):
        return wire.verify_request(
            headers, method=method, path=path, body=body, public_key_for=lookup or self._lookup, origins=origins, now=now
        )

    def _refused(self, reason, headers, **kw):
        with self.assertRaises(wire.Refused) as ctx:
            self._verify(headers, **kw)
        self.assertEqual(ctx.exception.reason, reason)

    def test_round_trip_and_refusals(self):
        ok = self._verify(self.headers)
        self.assertEqual((ok.device, ok.nonce, ok.timestamp, ok.origin), (self.device, NONCE, NOW, ORIGIN))
        self._refused("bad_signature", self.headers, body=b"{ }")
        self._refused("bad_signature", self.headers, path="/pair/status")
        self._refused("bad_signature", self.headers, method="GET")
        self._refused("expired", self.headers, now=NOW + 61)
        self._refused("expired", self.headers, now=NOW - 61)
        self._refused("unknown_key", self.headers, lookup=lambda _d: None)
        self._refused("unknown_key", self.headers, lookup=lambda _d: PrivateKey.generate().public_bytes())
        self._refused("unsigned", {k: v for k, v in self.headers.items() if k != wire.HEADER_SIGNATURE})
        self._refused("malformed", {**self.headers, wire.HEADER_NONCE: "short"})
        self._refused("malformed", {**self.headers, wire.HEADER_TIMESTAMP: "-1"})
        self._refused("malformed", self.headers, path="/mcp\r\nx: y")
        self._refused("malformed", self.headers, method="post")
        self._refused("bad_signature", {**self.headers, wire.HEADER_TIMESTAMP: str(NOW + 1)})

    def test_a_request_is_bound_to_one_licit(self):
        # F-06: a device paired with two Licits can't have a request replayed across them.
        self._refused("bad_signature", self.headers, origins=("https://other.example.com",))
        self.assertEqual(self._verify(self.headers, origins=("https://other.example.com", ORIGIN)).origin, ORIGIN)
        for bad in ((), "https://licit.example.com", ("HTTPS://Licit.example.com",), ("https://licit.example.com/",)):
            with self.assertRaises(ValueError):
                self._verify(self.headers, origins=bad)
        self.assertEqual(wire.normalize_origin("HTTPS://Licit.Example.com:443/mcp?x=1"), ORIGIN)
        self.assertEqual(wire.normalize_origin("http://127.0.0.1:8080/mcp"), "http://127.0.0.1:8080")
        for bad in ("ftp://x", "https://user@host", "licit.example.com", "https://"):
            with self.assertRaises(ValueError):
                wire.normalize_origin(bad)

    def test_the_nonce_must_be_held_for_the_whole_window(self):
        # F-06: every second the request verifies in must be covered by the hold.
        early = wire.sign_request(self.key, origin=ORIGIN, method="POST", path="/mcp", body=b"{}", now=NOW + 60, nonce=NONCE)
        first = self._verify(early, now=NOW)
        last_accepting_second = max(t for t in range(NOW, NOW + 200) if self._try(early, t))
        self.assertGreater(first.hold_until, last_accepting_second)

    def _try(self, headers, now):
        try:
            self._verify(headers, now=now)
        except wire.Refused:
            return False
        return True

    def test_a_repeated_header_is_refused(self):
        # F-13: never pick one of two values.
        for name in (wire.HEADER_DEVICE, wire.HEADER_SIGNATURE, wire.HEADER_NONCE, wire.HEADER_TIMESTAMP):
            doubled = {**self.headers, name: [self.headers[name], self.headers[name]]}
            self._refused("malformed", doubled)
        single_list = {k: [v] for k, v in self.headers.items()}
        self.assertEqual(self._verify(single_list).device, self.device)


class _Link:
    def __init__(self, reply):
        self.reply = reply
        self.frames = []

    def call(self, frame):
        self.frames.append(frame)
        if isinstance(self.reply, Exception):
            raise self.reply
        return self.reply


ARGS = {"repo": "acme/tacit"}


class GlueTest(unittest.TestCase):
    def _admitted(self, arguments=None):
        store = MemoryControlStore()
        store.add_principal("alice")
        store.add_principal("bob")
        store.add_binding("dev-1", "alice", "laptop")
        version = store.set_grant("alice", "github", _grant())
        control = AdmissionRecorder(store)
        gen = control.gates("alice", "laptop").with_grant("github", version, operation="github_repo_read")
        op = AdmittedOp(
            provider="github",
            operation="github_repo_read",
            grant_version=version,
            args_digest=args_digest(ARGS if arguments is None else arguments),
        )
        ref = control.admit(gen, op)
        return control, ref, gen

    def test_callable_carries_the_ref_once(self):
        control, ref, _ = self._admitted()
        link = _Link(BrokerReply(ok=True, result={"name": "tacit"}))
        call = broker_callable(link, control)
        self.assertEqual(call("alice", "github_repo_read", ARGS, _grant()), {"name": "tacit"})
        self.assertEqual(link.frames[0].op_ref, ref)
        with self.assertRaises(Denied):  # the admission can't be used twice
            call("alice", "github_repo_read", ARGS, _grant())
        self.assertEqual(len(link.frames), 1)

    def test_an_admission_fits_one_call_only(self):
        # F-05: a different person, connection, operation or arguments never gets the frame.
        bob_grant = _grant(principal="bob")
        for principal, operation, arguments, grant in (
            ("bob", "github_repo_read", ARGS, bob_grant),
            ("alice", "github_other_op", ARGS, _grant()),
            ("alice", "github_repo_read", {"repo": "acme/legal"}, _grant()),
            ("alice", "github_repo_read", ARGS, _grant(provider="linear")),
        ):
            control, _, _ = self._admitted()
            link = _Link(BrokerReply(ok=True, result={}))
            with self.assertRaises(Denied):
                broker_callable(link, control)(principal, operation, arguments, grant)
            self.assertEqual(link.frames, [])
            self.assertIsNone(control.take_admission())  # and it is spent, not left armed

    def test_abort_and_release_disarm_the_admission(self):
        # F-05: an admission the gateway gave up on must not become a frame later.
        for finish in ("abort", "release"):
            control, ref, gen = self._admitted()
            if finish == "abort":
                control.abort(ref, "denied", "stopped")
            else:
                control.release(ref, gen)
            self.assertIsNone(control.take_admission())
            link = _Link(BrokerReply(ok=True, result={}))
            with self.assertRaises(Denied):
                broker_callable(link, control)("alice", "github_repo_read", ARGS, _grant())
            self.assertEqual(link.frames, [])

    def test_a_stop_before_the_broker_leaves_nothing_armed_in_the_real_gateway(self):
        # F-05, end to end through the unchanged core gateway.
        store = MemoryControlStore()
        store.add_principal("alice")
        store.add_binding("dev-1", "alice", "laptop")
        store.set_grant("alice", "github", _grant())
        control = AdmissionRecorder(store)
        link = _Link(BrokerReply(ok=True, result={"name": "tacit"}))
        operation = Operation(
            name="github_repo_read",
            description="Read one repository.",
            input_schema={"type": "object", "properties": {"repo": {"type": "string"}}, "required": ["repo"]},
        )
        catalog = StaticCatalog({"github_repo_read": StaticCatalogEntry(provider="github", operation=operation)})
        gateway = Gateway(control=control, catalog=catalog, broker=broker_callable(link, control), require_headers=False)
        meta = {
            "io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientCapabilities": {},
        }
        request = json.dumps(
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
             "params": {"_meta": meta, "name": "github_repo_read", "arguments": ARGS}}
        )
        reply = gateway.handle("dev-1", request)
        self.assertEqual(reply["result"]["structuredContent"], {"name": "tacit"}, reply)
        self.assertEqual(len(link.frames), 1)

        def stop_alice(step):
            if step == "before_broker":
                store.stop("principal:alice") if hasattr(store, "_parse_target") else store.stop("alice")

        reply = gateway.handle("dev-1", request.replace('"id": 1', '"id": 2'), checkpoint=stop_alice)
        self.assertIn("error", reply)
        self.assertEqual(len(link.frames), 1)  # the broker was never called for the stopped call
        self.assertIsNone(control.take_admission())

    def test_callable_fails_closed(self):
        for reply, expected in (
            (BrokerReply.denied(), Denied),
            (BrokerReply.invalid(), Invalid),
            (BrokerReply.unavailable("GitHub rate limited"), Unavailable),
            (BrokerReply.unavailable(reason="broker_fault"), LinkUnavailable),
            ({"ok": True, "result": {}}, LinkUnavailable),
            (RuntimeError("boom"), LinkUnavailable),
        ):
            control, _, _ = self._admitted()
            with self.assertRaises(expected):
                broker_callable(_Link(reply), control)("alice", "github_repo_read", ARGS, _grant())
        with self.assertRaises(TypeError):
            broker_callable(_Link(BrokerReply.denied()), MemoryControlStore())

    def test_routing(self):
        github = _Link(BrokerReply(ok=True, result={"via": "broker"}))
        relay = _Link(RuntimeError("down"))
        router = RoutingBrokerLink({"github": github, "linear": relay})
        self.assertIsInstance(router, BrokerLink)
        self.assertEqual(router.call(_frame()).result, {"via": "broker"})
        linear = _frame(grant=_grant(provider="linear"), operation="linear_issue_read")
        self.assertEqual(router.call(linear).reason, "broker_fault")
        other = _frame(grant=_grant(provider="notion"), operation="notion_page_read")
        self.assertEqual(router.call(other).error, "denied")
        self.assertEqual(len(github.frames), 1)

    def test_routing_sees_a_connection_added_later(self):
        # F-10: no restart is needed for a new connection.
        table: dict = {}
        router = RoutingBrokerLink(table.get)
        self.assertEqual(router.call(_frame()).error, "denied")
        table["github"] = _Link(BrokerReply(ok=True, result={"via": "late"}))
        self.assertEqual(router.call(_frame()).result, {"via": "late"})
        self.assertEqual(RoutingBrokerLink(lambda _n: 1 / 0).call(_frame()).reason, "broker_fault")
        self.assertEqual(RoutingBrokerLink({"github": _Link("not a reply")}).call(_frame()).reason, "broker_fault")
        with self.assertRaises(TypeError):
            RoutingBrokerLink(["github"])


if __name__ == "__main__":
    unittest.main()
