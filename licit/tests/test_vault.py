"""Tests for Licit's broker-side vault: safe, paste page, connections, engine, admin.

All test values are generated at runtime so no credential-like literals exist
in the repository. No real network or home-directory paths are used.
"""

from __future__ import annotations

import contextlib
import http.client
import io
import json
import os
import re
import socket
import stat
import tempfile
import threading
import time
import unittest
import urllib.parse
from pathlib import Path
from typing import Any

from connectors.base import (
    Connector,
    Denied,
    FakeTransport,
    Grant,
    Invalid,
    Operation,
    Transport,
    Unavailable,
)
from connectors.fakes.github_fake import GRANTED_REPO, GitHubFake
from connectors.fakes.linear_fake import TEAM_BLD_ID, LinearFake
from connectors.github import GitHubConnector
from connectors.linear import LinearConnector
from licit.broker import DEFAULT_FACTORIES, AliasedConnector, ConnectorEngine
from licit.broker_admin import main as broker_admin_main
from licit.connections import ConnectionRegistry
from licit.link import SignedHttpLink
from licit.paste_page import PastePage
from licit.ports import (
    CANARY_PREFIX,
    CANARY_SLOT,
    AdmittedFrame,
    BrokerReply,
    Connection,
    Engine,
    Safe,
    SafeWriter,
    SlotState,
)
from licit.safe_file import HAVE_CRYPTO, FileSafe, FileSafeWriter, init_key_file, plant_canary
from licit.signing import PrivateKey
from licit.wire import b64u, b64u_decode

REF = "0123456789abcdef0123456789abcdef"


def _fresh_val(tag: str = "val") -> str:
    return f"fake-{tag}-{os.urandom(12).hex()}"


def _make_frame(
    *,
    principal: str = "alice",
    provider: str = "github",
    operation: str = "github_repo_read",
    workspace: str = "acme",
    resources: frozenset[str] = frozenset({GRANTED_REPO}),
    arguments: dict[str, Any] | None = None,
) -> AdmittedFrame:
    return AdmittedFrame(
        op_ref=REF,
        principal=principal,
        operation=operation,
        arguments={"repo": GRANTED_REPO} if arguments is None else arguments,
        grant=Grant(
            principal=principal,
            provider=provider,
            workspace=workspace,
            resources=resources,
        ),
        grant_version=1,
    )


class _CredentialCheckingTransport(Transport):
    """FakeTransport wrapper that fetches the credential on every send, like HttpTransport."""

    def __init__(self, inner: FakeTransport, credential) -> None:
        self._inner = inner
        self._credential = credential
        self.used_values: list[str] = []

    def send(self, method, path, *, query=None, body=None, headers=None):
        val = self._credential()
        if not val or not isinstance(val, str):
            raise Unavailable("Unavailable")
        self.used_values.append(val)
        return self._inner.send(method, path, query=query, body=body, headers=headers)


class _RecordingLinearConnector(LinearConnector):
    """LinearConnector subclass that records the grant and operation name it receives."""

    def __init__(self, transport, log: list[tuple[Grant, str]]) -> None:
        super().__init__(transport)
        self._log = log

    def call(self, grant, name, arguments):
        self._log.append((grant, name))
        return super().call(grant, name, arguments)


class _EffectConnector(Connector):
    provider = "demo"

    def __init__(self, transport=None) -> None:
        super().__init__(transport)
        self.called = False

    def operations(self):
        return {
            "demo_read": Operation(
                name="demo_read",
                description="Safe read.",
                input_schema={"type": "object", "properties": {}},
                effect=False,
            ),
            "demo_write": Operation(
                name="demo_write",
                description="Mutating op.",
                input_schema={"type": "object", "properties": {}},
                effect=True,
            ),
        }

    def run(self, grant, operation, arguments):
        self.called = True
        return {"ok": True}


class _LeakingConnector(Connector):
    provider = "leaky"

    def __init__(self, credential, exc_cls=RuntimeError) -> None:
        super().__init__(None)
        self._credential = credential
        self._exc_cls = exc_cls

    def operations(self):
        return {
            "leaky_read": Operation(
                name="leaky_read",
                description="Raises an error containing the slot value.",
                input_schema={"type": "object", "properties": {}},
                effect=False,
            )
        }

    def run(self, grant, operation, arguments):
        val = self._credential()
        raise self._exc_cls(f"upstream failed while using {val}")


@unittest.skipUnless(HAVE_CRYPTO, "needs the pinned cryptography package")
class SafeFileTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.base = Path(self._tmp.name)
        self.root = self.base / "safe"
        self.key_file = self.base / "safe.key"
        init_key_file(self.key_file)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_round_trip_and_fresh_nonce_each_write(self) -> None:
        writer = FileSafeWriter(self.root, self.key_file)
        safe = FileSafe(self.root, self.key_file)
        self.assertIsInstance(safe, Safe)
        self.assertIsInstance(writer, SafeWriter)

        sample = _fresh_val("rt")
        writer.put("github-shared", sample)
        first_disk = (self.root / "github-shared.sealed").read_bytes()
        self.assertEqual(safe.read("github-shared"), sample)
        self.assertNotIn(sample.encode("utf-8"), first_disk)

        writer.put("github-shared", sample)
        second_disk = (self.root / "github-shared.sealed").read_bytes()
        self.assertNotEqual(first_disk, second_disk)
        self.assertEqual(safe.read("github-shared"), sample)

        # Private slot opens only with the matching owner, never with owner=None or wrong owner
        priv_val = _fresh_val("priv")
        writer.put("lin-bob", priv_val, owner="bob")
        self.assertEqual(safe.read("lin-bob", owner="bob"), priv_val)
        with self.assertRaises(Unavailable):
            safe.read("lin-bob")
        with self.assertRaises(Unavailable):
            safe.read("lin-bob", owner=None)
        with self.assertRaises(Unavailable):
            safe.read("lin-bob", owner="alice")

        # Shared slot cannot be opened with a non-None owner
        with self.assertRaises(Unavailable):
            safe.read("github-shared", owner="alice")

        # put() requires owner as keyword-only
        with self.assertRaises(TypeError):
            writer.put("kw-only", _fresh_val("kw"), "bob")  # type: ignore[misc]

        writer.delete("github-shared")
        with self.assertRaises(Unavailable):
            safe.read("github-shared")
        self.assertEqual(safe.describe("github-shared"), SlotState(slot="github-shared", is_set=False))

    def test_tampering_wrong_key_moved_slot_and_edited_owner_all_unavailable(self) -> None:
        writer = FileSafeWriter(self.root, self.key_file)
        safe = FileSafe(self.root, self.key_file)
        sample = _fresh_val("tamper")
        writer.put("slot-a", sample, owner="alice")
        slot_path = self.root / "slot-a.sealed"
        original_bytes = slot_path.read_bytes()

        # Wrong key
        other_key = self.base / "other.key"
        init_key_file(other_key)
        wrong_safe = FileSafe(self.root, other_key)
        with self.assertRaises(Unavailable):
            wrong_safe.read("slot-a", owner="alice")

        # Moved to another slot name
        moved_path = self.root / "slot-b.sealed"
        moved_path.write_bytes(original_bytes)
        os.chmod(moved_path, 0o600)
        with self.assertRaises(Unavailable):
            safe.read("slot-b", owner="alice")
        moved_path.unlink()

        # Edited owner field in JSON envelope (even if caller passes matching new owner)
        envelope = json.loads(original_bytes.decode("utf-8"))
        envelope["owner"] = "bob"
        slot_path.write_text(json.dumps(envelope), encoding="utf-8")
        with self.assertRaises(Unavailable):
            safe.read("slot-a", owner="alice")
        with self.assertRaises(Unavailable):
            safe.read("slot-a", owner="bob")

        # Flipped decoded byte in sealed ciphertext (valid canonical base64url)
        envelope = json.loads(original_bytes.decode("utf-8"))
        ct = bytearray(b64u_decode(envelope["sealed"]))
        ct[0] ^= 0x01
        envelope["sealed"] = b64u(bytes(ct))
        slot_path.write_text(json.dumps(envelope), encoding="utf-8")
        with self.assertRaises(Unavailable):
            safe.read("slot-a", owner="alice")

        # Flipped decoded byte in nonce
        envelope = json.loads(original_bytes.decode("utf-8"))
        nonce_raw = bytearray(b64u_decode(envelope["nonce"]))
        nonce_raw[0] ^= 0x80
        envelope["nonce"] = b64u(bytes(nonce_raw))
        slot_path.write_text(json.dumps(envelope), encoding="utf-8")
        with self.assertRaises(Unavailable):
            safe.read("slot-a", owner="alice")

        # Corrupted JSON
        slot_path.write_bytes(b"{not-json")
        with self.assertRaises(Unavailable):
            safe.read("slot-a", owner="alice")

    def test_modes_key_inside_root_and_group_readable_refused(self) -> None:
        self.assertEqual(stat.S_IMODE(self.key_file.stat().st_mode), 0o600)
        with self.assertRaises(FileExistsError):
            init_key_file(self.key_file)

        writer = FileSafeWriter(self.root, self.key_file)
        self.assertEqual(stat.S_IMODE(self.root.stat().st_mode), 0o700)
        writer.put("mode-check", _fresh_val("mode"))
        self.assertEqual(
            stat.S_IMODE((self.root / "mode-check.sealed").stat().st_mode),
            0o600,
        )

        # Key file inside root is refused
        inner_key = self.root / "inside.key"
        init_key_file(inner_key)
        with self.assertRaises(ValueError):
            FileSafe(self.root, inner_key)
        with self.assertRaises(ValueError):
            FileSafeWriter(self.root, inner_key)

        # Key file inside a subdirectory of root is refused
        nested_dir = self.root / "nested"
        nested_dir.mkdir(mode=0o700)
        nested_key = nested_dir / "inside.key"
        init_key_file(nested_key)
        with self.assertRaises(ValueError):
            FileSafe(self.root, nested_key)

        # Group-readable and world-readable key files are refused
        loose_key = self.base / "loose.key"
        init_key_file(loose_key)
        for bad_mode in (0o640, 0o604, 0o700):
            os.chmod(loose_key, bad_mode)
            with self.assertRaises(PermissionError):
                FileSafe(self.root, loose_key)
            with self.assertRaises(PermissionError):
                FileSafeWriter(self.root, loose_key)

        # Symlinked key file is refused
        link_key = self.base / "link.key"
        link_key.symlink_to(self.key_file)
        with self.assertRaises(ValueError):
            FileSafe(self.root, link_key)

    def test_value_validation_and_bad_slot_denied(self) -> None:
        writer = FileSafeWriter(self.root, self.key_file)
        safe = FileSafe(self.root, self.key_file)

        for bad_slot in ("", "../etc", "UPPER", "a_b", "a" * 64):
            with self.assertRaises(Denied):
                safe.read(bad_slot)
            with self.assertRaises(ValueError):
                writer.put(bad_slot, _fresh_val("badslot"))

        for bad_val in (
            "",
            "\n" + _fresh_val("nl"),
            _fresh_val("nl") + "\n",
            _fresh_val("cr") + "\r",
            "abc\x00def",
            "x" * 16385,
        ):
            with self.assertRaises(ValueError) as ctx:
                writer.put("good-slot", bad_val)
            if bad_val and len(bad_val) < 100:
                self.assertNotIn(bad_val, str(ctx.exception))

    def test_no_leak_in_describe_repr_str_or_exceptions(self) -> None:
        writer = FileSafeWriter(self.root, self.key_file)
        safe = FileSafe(self.root, self.key_file)
        key_hex = self.key_file.read_text(encoding="ascii").strip()
        sample = _fresh_val("noleak")
        writer.put("slot-x", sample, owner="alice")

        state = safe.describe("slot-x")
        self.assertTrue(state.is_set)
        self.assertEqual(state.slot, "slot-x")
        self.assertEqual(state.owner, "alice")
        self.assertIsInstance(state.updated_at, int)

        for text in (
            repr(safe),
            str(safe),
            repr(writer),
            str(writer),
            repr(state),
            str(state),
        ):
            self.assertNotIn(sample, text)
            self.assertNotIn(key_hex, text)

        # Wrong key exception leaks neither value nor key
        other_key = self.base / "wrong.key"
        init_key_file(other_key)
        wrong_key_hex = other_key.read_text(encoding="ascii").strip()
        wrong_safe = FileSafe(self.root, other_key)
        with self.assertRaises(Unavailable) as ctx:
            wrong_safe.read("slot-x", owner="alice")
        self.assertNotIn(sample, str(ctx.exception))
        self.assertNotIn(key_hex, str(ctx.exception))
        self.assertNotIn(wrong_key_hex, str(ctx.exception))

        # Bad value exception leaks no value
        bad_with_nl = sample + "\n"
        with self.assertRaises(ValueError) as vctx:
            writer.put("slot-x", bad_with_nl)
        self.assertNotIn(sample, str(vctx.exception))

    def test_loose_modes_on_safe_dir_sealed_file_and_registry_are_refused(self) -> None:
        # Pre-existing loose safe directory is refused.
        self.root.mkdir(mode=0o755)
        os.chmod(self.root, 0o755)
        with self.assertRaises(PermissionError):
            FileSafe(self.root, self.key_file)
        with self.assertRaises(PermissionError):
            FileSafeWriter(self.root, self.key_file)

        # Nested newly created safe directories get 0700 all the way down.
        nested_parent = self.base / "new-parent"
        nested_safe = nested_parent / "safe"
        FileSafeWriter(nested_safe, self.key_file)
        self.assertEqual(stat.S_IMODE(nested_parent.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(nested_safe.stat().st_mode), 0o700)

        # Loose .sealed file is refused on read and describe.
        os.chmod(self.root, 0o700)
        writer = FileSafeWriter(self.root, self.key_file)
        writer.put("slot-a", _fresh_val("m"))
        os.chmod(self.root / "slot-a.sealed", 0o644)
        safe = FileSafe(self.root, self.key_file)
        with self.assertRaises(Unavailable):
            safe.read("slot-a")
        with self.assertRaises(Unavailable):
            safe.describe("slot-a")

        # Loose connections.json and loose lock file are refused; newly created parents are 0700.
        reg_parent = self.base / "reg-parent" / "sub"
        reg_path = reg_parent / "connections.json"
        reg = ConnectionRegistry(reg_path)
        reg.add(Connection(name="github", connector="github", slot="slot-a"))
        self.assertEqual(stat.S_IMODE((self.base / "reg-parent").stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(reg_parent.stat().st_mode), 0o700)
        os.chmod(reg_path, 0o644)
        with self.assertRaises(PermissionError):
            ConnectionRegistry(reg_path).all()
        os.chmod(reg_path, 0o600)
        lock_path = reg_parent / ".connections.json.lock"
        os.chmod(lock_path, 0o644)
        with self.assertRaises(PermissionError):
            ConnectionRegistry(reg_path).add(
                Connection(name="linear", connector="linear", slot="slot-b")
            )

    def test_describe_verifies_aead_and_list_slots_survives_corrupt_file(self) -> None:
        writer = FileSafeWriter(self.root, self.key_file)
        safe = FileSafe(self.root, self.key_file)
        writer.put("good-slot", _fresh_val("ok"), owner="bob")
        writer.put("tampered-slot", _fresh_val("tamp"), owner="alice")

        # Editing envelope owner breaks AEAD verification in describe().
        tampered_path = self.root / "tampered-slot.sealed"
        env = json.loads(tampered_path.read_text(encoding="utf-8"))
        env["owner"] = "bob"
        tampered_path.write_text(json.dumps(env), encoding="utf-8")
        with self.assertRaises(Unavailable):
            safe.describe("tampered-slot")

        # Wrong key also fails describe() instead of reporting is_set=True.
        other_key = self.base / "other-desc.key"
        init_key_file(other_key)
        wrong_safe = FileSafe(self.root, other_key)
        with self.assertRaises(Unavailable):
            wrong_safe.describe("good-slot")

        # Truncated/corrupt slot file does not crash list_slots(); reported as not set.
        bad_path = self.root / "bad-slot.sealed"
        bad_path.write_bytes(b"")
        os.chmod(bad_path, 0o600)
        slots = {s.slot: s.is_set for s in safe.list_slots()}
        self.assertEqual(slots["good-slot"], True)
        self.assertEqual(slots["bad-slot"], False)
        self.assertEqual(slots["tampered-slot"], False)

    def test_internal_crlf_rejected_and_0400_key_accepted(self) -> None:
        writer = FileSafeWriter(self.root, self.key_file)
        for bad_val in ("part1\r\npart2", "part1\npart2", "part1\rpart2"):
            with self.assertRaises(ValueError) as ctx:
                writer.put("slot-crlf", bad_val)
            self.assertNotIn("part1", str(ctx.exception))

        os.chmod(self.key_file, 0o400)
        try:
            safe = FileSafe(self.root, self.key_file)
            writer_ro = FileSafeWriter(self.root, self.key_file)
            sample = _fresh_val("rokey")
            writer_ro.put("slot-ro", sample)
            self.assertEqual(safe.read("slot-ro"), sample)
        finally:
            os.chmod(self.key_file, 0o600)


class _SlowWriter:
    """SafeWriter wrapper that pauses inside put() to make races deterministic."""

    def __init__(self, inner: FileSafeWriter) -> None:
        self._inner = inner
        self.calls = 0
        self.entered = threading.Event()
        self.release = threading.Event()

    def put(self, slot: str, value: str, *, owner: str | None = None) -> None:
        self.calls += 1
        self.entered.set()
        self.release.wait(timeout=2.0)
        self._inner.put(slot, value, owner=owner)

    def delete(self, slot: str) -> None:
        self._inner.delete(slot)


@unittest.skipUnless(HAVE_CRYPTO, "needs the pinned cryptography package")
class PastePageTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.base = Path(self._tmp.name)
        self.root = self.base / "safe"
        self.key_file = self.base / "safe.key"
        init_key_file(self.key_file)
        self.writer = FileSafeWriter(self.root, self.key_file)
        self.safe = FileSafe(self.root, self.key_file)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _raw_request(
        self,
        url: str,
        method: str = "GET",
        *,
        path: str | None = None,
        headers: dict[str, str] | None = None,
        body: bytes | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        parsed = urllib.parse.urlsplit(url)
        conn = http.client.HTTPConnection("127.0.0.1", parsed.port, timeout=5)
        try:
            req_path = parsed.path if path is None else path
            req_headers = dict(headers or {})
            conn.putrequest(method, req_path, skip_host=("Host" in req_headers))
            for k, v in req_headers.items():
                conn.putheader(k, v)
            if body is not None and "Content-Length" not in req_headers:
                conn.putheader("Content-Length", str(len(body)))
            conn.endheaders(body)
            resp = conn.getresponse()
            data = resp.read()
            hdrs = {k.lower(): v for k, v in resp.getheaders()}
            return resp.status, hdrs, data
        finally:
            conn.close()

    def _extract_csrf(self, html_body: bytes) -> str:
        match = re.search(rb'name="csrf"\s+value="([^"]+)"', html_body)
        self.assertIsNotNone(match, "missing hidden csrf field in paste form")
        assert match is not None
        return match.group(1).decode("ascii")

    def _get_csrf(self, url: str) -> str:
        st, _, body = self._raw_request(url, "GET")
        self.assertEqual(st, 200)
        return self._extract_csrf(body)

    def test_get_headers_and_post_round_trip_no_echo_no_log(self) -> None:
        sample = _fresh_val("paste")
        out_buf = io.StringIO()
        err_buf = io.StringIO()
        with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
            page = PastePage(self.writer, slot="github-main", owner="alice")
            try:
                self.assertEqual(page._server.server_address[0], "127.0.0.1")
                url = page.url()
                self.assertTrue(url.startswith("http://127.0.0.1:"))
                self.assertIn("/k/", url)

                status, hdrs, body = self._raw_request(url, "GET")
                self.assertEqual(status, 200)
                self.assertEqual(hdrs.get("cache-control"), "no-store")
                self.assertEqual(
                    hdrs.get("content-security-policy"),
                    "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'",
                )
                self.assertEqual(hdrs.get("x-frame-options"), "DENY")
                self.assertEqual(hdrs.get("x-content-type-options"), "nosniff")
                self.assertEqual(hdrs.get("referrer-policy"), "no-referrer")
                self.assertIn(b'type="password"', body)
                self.assertNotIn(b"<script", body.lower())
                csrf_val = self._extract_csrf(body)

                form_body = urllib.parse.urlencode({"value": sample, "csrf": csrf_val}).encode("utf-8")
                status, hdrs, reply = self._raw_request(
                    url,
                    "POST",
                    headers={"Content-Type": "application/x-www-form-urlencoded"},
                    body=form_body,
                )
                self.assertEqual(status, 200)
                self.assertEqual(reply.decode("utf-8"), "Saved. You can close this tab.")
                self.assertNotIn(sample.encode("utf-8"), reply)
                self.assertTrue(page.wait(1.0))

                # Page is dead for good after use
                st2, _, rep2 = self._raw_request(url, "GET")
                self.assertEqual(st2, 404)
                self.assertNotIn(sample.encode("utf-8"), rep2)
                st3, _, rep3 = self._raw_request(
                    url,
                    "POST",
                    headers={"Content-Type": "application/x-www-form-urlencoded"},
                    body=form_body,
                )
                self.assertEqual(st3, 404)
                self.assertNotIn(sample.encode("utf-8"), rep3)
            finally:
                page.close()

        self.assertEqual(self.safe.read("github-main", owner="alice"), sample)
        self.assertEqual(self.safe.describe("github-main").owner, "alice")
        self.assertNotIn(sample, out_buf.getvalue())
        self.assertNotIn(sample, err_buf.getvalue())

    def test_two_racing_posts_store_only_one_value(self) -> None:
        slow = _SlowWriter(self.writer)
        val1 = _fresh_val("race1")
        val2 = _fresh_val("race2")
        page = PastePage(slow, slot="race-slot")
        try:
            url = page.url()
            csrf_val = self._get_csrf(url)
            results: list[tuple[int, bytes]] = []
            lock = threading.Lock()

            def post_val(v: str) -> None:
                body = urllib.parse.urlencode({"value": v, "csrf": csrf_val}).encode("utf-8")
                st, _, rep = self._raw_request(
                    url,
                    "POST",
                    headers={"Content-Type": "application/x-www-form-urlencoded"},
                    body=body,
                )
                with lock:
                    results.append((st, rep))

            t1 = threading.Thread(target=post_val, args=(val1,))
            t2 = threading.Thread(target=post_val, args=(val2,))
            t1.start()
            self.assertTrue(slow.entered.wait(timeout=2.0))
            t2.start()
            # Give t2 a moment to contend on the page lock before releasing t1
            threading.Event().wait(0.05)
            slow.release.set()
            t1.join(timeout=5.0)
            t2.join(timeout=5.0)

            self.assertEqual(slow.calls, 1)
            statuses = sorted(st for st, _ in results)
            self.assertEqual(statuses, [200, 404])
            stored = self.safe.read("race-slot")
            self.assertIn(stored, (val1, val2))
            for _, rep in results:
                self.assertNotIn(val1.encode("utf-8"), rep)
                self.assertNotIn(val2.encode("utf-8"), rep)
        finally:
            page.close()

    def test_refusals_wrong_id_expiry_host_origin_size_method_path(self) -> None:
        now = [1_000.0]
        page = PastePage(self.writer, slot="guard-slot", ttl_s=60.0, clock=lambda: now[0])
        try:
            url = page.url()
            parsed = urllib.parse.urlsplit(url)
            port = parsed.port

            # Wrong id
            st, _, _ = self._raw_request(url, "GET", path="/k/wrong-id-value")
            self.assertEqual(st, 404)

            # Wrong path
            st, _, _ = self._raw_request(url, "GET", path="/")
            self.assertEqual(st, 404)

            # Wrong method
            st, _, _ = self._raw_request(url, "PUT")
            self.assertEqual(st, 404)

            # Bad Host (DNS rebinding)
            st, _, _ = self._raw_request(url, "GET", headers={"Host": f"evil.example:{port}"})
            self.assertEqual(st, 404)

            # Valid localhost Host works
            st, _, _ = self._raw_request(url, "GET", headers={"Host": f"localhost:{port}"})
            self.assertEqual(st, 200)

            # Foreign Origin and null Origin
            for bad_origin in ("https://evil.example", "null", f"https://127.0.0.1:{port}"):
                st, _, _ = self._raw_request(
                    url,
                    "POST",
                    headers={
                        "Content-Type": "application/x-www-form-urlencoded",
                        "Origin": bad_origin,
                    },
                    body=b"value=something",
                )
                self.assertEqual(st, 404)

            # Transfer-Encoding refused
            st, _, _ = self._raw_request(
                url,
                "POST",
                headers={
                    "Content-Type": "application/x-www-form-urlencoded",
                    "Transfer-Encoding": "chunked",
                },
                body=b"5\r\nhello\r\n0\r\n\r\n",
            )
            self.assertEqual(st, 404)

            # Oversized body (> 32 KiB)
            big_body = b"value=" + (b"a" * (32 * 1024))
            st, _, _ = self._raw_request(
                url,
                "POST",
                headers={"Content-Type": "application/x-www-form-urlencoded"},
                body=big_body,
            )
            self.assertEqual(st, 404)

            # Expiry
            now[0] += 61.0
            st, _, _ = self._raw_request(url, "GET")
            self.assertEqual(st, 404)
            st, _, _ = self._raw_request(
                url,
                "POST",
                headers={"Content-Type": "application/x-www-form-urlencoded"},
                body=urllib.parse.urlencode({"value": _fresh_val("exp")}).encode("utf-8"),
            )
            self.assertEqual(st, 404)
            self.assertFalse(page.wait(0.05))
        finally:
            page.close()

    def test_constructor_rejects_bad_ttl_and_same_origin_post_succeeds(self) -> None:
        for bad_ttl in (0, -1, True, float("nan"), float("inf")):
            with self.assertRaises(ValueError):
                PastePage(self.writer, slot="bad-ttl", ttl_s=bad_ttl)

        sample = _fresh_val("sameorigin")
        with PastePage(self.writer, slot="origin-ok") as page:
            url = page.url()
            csrf_val = self._get_csrf(url)
            port = urllib.parse.urlsplit(url).port
            st, _, rep = self._raw_request(
                url,
                "POST",
                headers={
                    "Content-Type": "application/x-www-form-urlencoded",
                    "Origin": f"http://127.0.0.1:{port}",
                    "Sec-Fetch-Site": "same-origin",
                },
                body=urllib.parse.urlencode({"value": sample, "csrf": csrf_val}).encode("utf-8"),
            )
            self.assertEqual(st, 200)
            self.assertEqual(rep.decode("utf-8"), "Saved. You can close this tab.")
        self.assertEqual(self.safe.read("origin-ok"), sample)

    def test_default_ttl_is_120_and_bind_all_enforces_loopback_host(self) -> None:
        from licit.paste_page import DEFAULT_TTL_S

        self.assertEqual(DEFAULT_TTL_S, 120.0)

        for bad_port in (-1, 65536, True):
            with self.assertRaises(ValueError):
                PastePage(self.writer, slot="bad-port", port=bad_port)  # type: ignore[arg-type]

        sample = _fresh_val("bindall")
        with PastePage(self.writer, slot="bind-slot", port=0, bind_all=True) as page:
            self.assertEqual(page._server.server_address[0], "0.0.0.0")
            url = page.url()
            self.assertTrue(url.startswith("http://127.0.0.1:"))
            port = urllib.parse.urlsplit(url).port

            # Non-loopback Host headers are still refused under bind_all=True
            for bad_host in (f"0.0.0.0:{port}", f"evil.example:{port}"):
                st, _, _ = self._raw_request(url, "GET", headers={"Host": bad_host})
                self.assertEqual(st, 404)

            # Loopback Host succeeds
            st, _, body = self._raw_request(url, "GET", headers={"Host": f"127.0.0.1:{port}"})
            self.assertEqual(st, 200)
            csrf_val = self._extract_csrf(body)

            # Cross-site / missing csrf / wrong content-type are refused under bind_all=True too.
            st_bad, _, _ = self._raw_request(
                url,
                "POST",
                headers={"Content-Type": "application/x-www-form-urlencoded"},
                body=urllib.parse.urlencode({"value": sample}).encode("utf-8"),
            )
            self.assertEqual(st_bad, 404)

            st, _, rep = self._raw_request(
                url,
                "POST",
                headers={"Content-Type": "application/x-www-form-urlencoded"},
                body=urllib.parse.urlencode({"value": sample, "csrf": csrf_val}).encode("utf-8"),
            )
            self.assertEqual(st, 200)
            self.assertEqual(rep.decode("utf-8"), "Saved. You can close this tab.")
        self.assertEqual(self.safe.read("bind-slot"), sample)

    def test_paste_page_blocks_cross_site_text_plain_non_ascii_csrf_and_framing(self) -> None:
        with PastePage(self.writer, slot="hard-slot") as page:
            self.assertIs(page._clock, time.monotonic)
            url = page.url()
            st, hdrs, body = self._raw_request(url, "GET", headers={"Sec-Fetch-Site": "none"})
            self.assertEqual(st, 200)
            self.assertIn("frame-ancestors 'none'", hdrs.get("content-security-policy", ""))
            self.assertEqual(hdrs.get("x-frame-options"), "DENY")
            csrf_val = self._extract_csrf(body)

            # Non-ASCII path returns 404 cleanly without crashing compare_digest.
            port = urllib.parse.urlsplit(url).port
            assert port is not None
            raw_sock = socket.create_connection(("127.0.0.1", port), timeout=5.0)
            try:
                raw_sock.sendall(
                    f"GET /k/\xff HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n".encode(
                        "latin-1"
                    )
                )
                raw_resp = b""
                while True:
                    chunk = raw_sock.recv(4096)
                    if not chunk:
                        break
                    raw_resp += chunk
            finally:
                raw_sock.close()
            self.assertTrue(raw_resp.startswith(b"HTTP/1.1 404 "), raw_resp[:80])

            # Cross-site text/plain POST without Origin refused.
            st_cs, _, _ = self._raw_request(
                url,
                "POST",
                headers={"Content-Type": "text/plain", "Sec-Fetch-Site": "cross-site"},
                body=urllib.parse.urlencode({"value": "planted", "csrf": csrf_val}).encode("utf-8"),
            )
            self.assertEqual(st_cs, 404)

            # text/plain even without Sec-Fetch-Site refused.
            st_tp, _, _ = self._raw_request(
                url,
                "POST",
                headers={"Content-Type": "text/plain"},
                body=urllib.parse.urlencode({"value": "planted", "csrf": csrf_val}).encode("utf-8"),
            )
            self.assertEqual(st_tp, 404)

            # Missing Content-Type refused.
            st_noct, _, _ = self._raw_request(
                url,
                "POST",
                body=urllib.parse.urlencode({"value": "planted", "csrf": csrf_val}).encode("utf-8"),
            )
            self.assertEqual(st_noct, 404)

            # Sec-Fetch-Site cross-site or same-site refused even with valid csrf and form Content-Type.
            for bad_sfs in ("cross-site", "same-site"):
                st_sfs, _, _ = self._raw_request(
                    url,
                    "POST",
                    headers={
                        "Content-Type": "application/x-www-form-urlencoded",
                        "Sec-Fetch-Site": bad_sfs,
                    },
                    body=urllib.parse.urlencode({"value": "planted", "csrf": csrf_val}).encode("utf-8"),
                )
                self.assertEqual(st_sfs, 404)

            # Missing or wrong csrf field refused.
            for bad_fields in (
                {"value": "planted"},
                {"value": "planted", "csrf": "wrong"},
                {"value": "planted", "csrf": "\u00ff"},
            ):
                st_csrf, _, _ = self._raw_request(
                    url,
                    "POST",
                    headers={"Content-Type": "application/x-www-form-urlencoded"},
                    body=urllib.parse.urlencode(bad_fields).encode("utf-8"),
                )
                self.assertEqual(st_csrf, 404)

            self.assertFalse(self.safe.describe("hard-slot").is_set)

    def test_paste_page_enforces_total_request_deadline_on_slow_clients(self) -> None:
        with PastePage(self.writer, slot="slow-slot", request_timeout_s=0.25) as page:
            port = urllib.parse.urlsplit(page.url()).port
            assert port is not None
            # 1. Idle incomplete request line times out cleanly.
            s1 = socket.create_connection(("127.0.0.1", port), timeout=2.0)
            try:
                t0 = time.monotonic()
                s1.sendall(b"GET /")
                data = s1.recv(1024)
                elapsed = time.monotonic() - t0
                self.assertEqual(data, b"")
                self.assertLess(elapsed, 1.5)
            finally:
                s1.close()

            # 2. Trickling headers 1 byte every 0.05s still hits the total 0.25s deadline.
            s2 = socket.create_connection(("127.0.0.1", port), timeout=2.0)
            try:
                t0 = time.monotonic()
                s2.sendall(b"GET /k/x HTTP/1.1\r\n")
                closed = False
                for _ in range(25):
                    time.sleep(0.05)
                    try:
                        s2.sendall(b"X")
                    except OSError:
                        closed = True
                        break
                    s2.settimeout(0.01)
                    try:
                        chunk = s2.recv(64)
                        if chunk == b"":
                            closed = True
                            break
                    except TimeoutError:
                        pass
                    except OSError:
                        closed = True
                        break
                elapsed = time.monotonic() - t0
                self.assertTrue(closed)
                self.assertLess(elapsed, 1.5)
            finally:
                s2.close()


class ConnectionsRegistryTest(unittest.TestCase):
    def test_add_get_all_remove_and_duplicates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "connections.json"
            reg = ConnectionRegistry(path)
            self.assertEqual(reg.all(), [])
            self.assertIsNone(reg.get("github"))

            c1 = Connection(
                name="github",
                connector="github",
                slot="gh-slot",
                workspace="acme",
                allowed_resources=frozenset({GRANTED_REPO}),
            )
            c2 = Connection(name="linearb", connector="linear", slot="lin-bob", owner="bob")
            reg.add(c1)
            reg.add(c2)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            self.assertEqual(reg.get("github"), c1)
            self.assertEqual(reg.get("linearb"), c2)
            self.assertEqual(reg.all(), [c1, c2])

            # Duplicate name refused
            with self.assertRaises(ValueError):
                reg.add(Connection(name="github", connector="github", slot="other-slot"))

            # Duplicate slot refused
            with self.assertRaises(ValueError):
                reg.add(Connection(name="github2", connector="github", slot="gh-slot"))

            # Reload from disk
            reg2 = ConnectionRegistry(path)
            self.assertEqual(reg2.all(), [c1, c2])

            reg2.remove("github")
            self.assertIsNone(reg2.get("github"))
            self.assertEqual(reg2.all(), [c2])

            with self.assertRaises(KeyError):
                reg2.remove("github")

    def test_strict_parse_rejects_malformed_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            for idx, bad_text in enumerate(
                (
                    '{"v": 1, "v": 1, "connections": []}',
                    '{"v": 2, "connections": []}',
                    '{"v": 1, "connections": [], "extra": 1}',
                    '{"v": 1, "connections": [{"name":"a","connector":"github","slot":"s1","owner":null,"workspace":null,"allowed_resources":null},{"name":"b","connector":"github","slot":"s1","owner":null,"workspace":null,"allowed_resources":null}]}',
                    '{"v": 1, "connections": [{"name":"a","connector":"github","slot":"s1","owner":null,"workspace":"","allowed_resources":null}]}',
                    '{"v": 1, "connections": [{"name":"a","connector":"github","slot":"s1","owner":null,"workspace":null,"allowed_resources":[]}]}',
                )
            ):
                bad_path = Path(tmp) / f"bad-{idx}.json"
                bad_path.write_text(bad_text, encoding="utf-8")
                os.chmod(bad_path, 0o600)
                with self.assertRaises(ValueError):
                    ConnectionRegistry(bad_path)

    def test_concurrent_processes_do_not_lose_registry_updates(self) -> None:
        import subprocess
        import sys

        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp) / "data"
            key_file = Path(tmp) / "broker.key"
            gw_root = Path(__file__).resolve().parents[2]
            procs = []
            for i in range(4):
                procs.append(
                    subprocess.Popen(
                        [
                            sys.executable,
                            "-m",
                            "licit.broker_admin",
                            "--data",
                            str(data_dir),
                            "--key-file",
                            str(key_file),
                            "conn",
                            "add",
                            "--name",
                            f"gh{i}",
                            "--connector",
                            "github",
                            "--slot",
                            f"slot-{i}",
                        ],
                        cwd=str(gw_root),
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                    )
                )
            for p in procs:
                out, err = p.communicate(timeout=15)
                self.assertEqual(p.returncode, 0, err.decode("utf-8", "replace"))
            reg = ConnectionRegistry(data_dir / "connections.json")
            self.assertEqual([c.name for c in reg.all()], ["gh0", "gh1", "gh2", "gh3"])


@unittest.skipUnless(HAVE_CRYPTO, "needs the pinned cryptography package")
class BrokerEngineTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.base = Path(self._tmp.name)
        self.root = self.base / "safe"
        self.key_file = self.base / "safe.key"
        init_key_file(self.key_file)
        self.writer = FileSafeWriter(self.root, self.key_file)
        self.safe = FileSafe(self.root, self.key_file)
        self.registry = ConnectionRegistry(self.base / "connections.json")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_shared_github_connection_returns_projection(self) -> None:
        gh_val = _fresh_val("gh")
        self.writer.put("gh-shared", gh_val)
        self.registry.add(Connection(name="github", connector="github", slot="gh-shared"))

        transports: list[_CredentialCheckingTransport] = []

        def make_github(cred):
            t = _CredentialCheckingTransport(FakeTransport(GitHubFake()), cred)
            transports.append(t)
            return GitHubConnector(t)

        engine = ConnectorEngine(self.registry, self.safe, factories={"github": make_github})
        self.assertIsInstance(engine, Engine)

        reply = engine.handle(_make_frame())
        self.assertTrue(reply.ok)
        assert reply.result is not None
        self.assertEqual(reply.result["full_name"], GRANTED_REPO)
        self.assertEqual(transports[0].used_values, [gh_val])

    def test_private_connection_owner_enforced(self) -> None:
        self.writer.put("gh-bob", _fresh_val("ghbob"), owner="bob")
        self.registry.add(
            Connection(name="ghbob", connector="github", slot="gh-bob", owner="bob")
        )
        engine = ConnectorEngine(
            self.registry,
            self.safe,
            factories={
                "github": lambda cred: GitHubConnector(
                    _CredentialCheckingTransport(FakeTransport(GitHubFake()), cred)
                )
            },
        )

        # Alice is denied
        denied_reply = engine.handle(
            _make_frame(principal="alice", provider="ghbob", operation="ghbob_repo_read")
        )
        self.assertEqual(denied_reply, BrokerReply.denied())

        # Bob succeeds
        ok_reply = engine.handle(
            _make_frame(principal="bob", provider="ghbob", operation="ghbob_repo_read")
        )
        self.assertTrue(ok_reply.ok)
        assert ok_reply.result is not None
        self.assertEqual(ok_reply.result["full_name"], GRANTED_REPO)

    def test_aliased_connection_translates_operation_and_provider(self) -> None:
        self.writer.put("lin-bob", _fresh_val("linbob"), owner="bob")
        self.registry.add(
            Connection(name="linearb", connector="linear", slot="lin-bob", owner="bob")
        )
        seen: list[tuple[Grant, str]] = []

        def make_linear(cred):
            return _RecordingLinearConnector(
                _CredentialCheckingTransport(FakeTransport(LinearFake()), cred),
                seen,
            )

        engine = ConnectorEngine(self.registry, self.safe, factories={"linear": make_linear})
        frame = _make_frame(
            principal="bob",
            provider="linearb",
            operation="linearb_issue_read",
            workspace="org-tfw-pilot",
            resources=frozenset({TEAM_BLD_ID}),
            arguments={"identifier": "BLD-1"},
        )
        reply = engine.handle(frame)
        self.assertTrue(reply.ok)
        assert reply.result is not None
        self.assertEqual(reply.result["identifier"], "BLD-1")
        self.assertEqual(len(seen), 1)
        inner_grant, inner_op = seen[0]
        self.assertEqual(inner_grant.provider, "linear")
        self.assertEqual(inner_op, "linear_issue_read")

        # Unaliased operation name is denied on the aliased connection.
        unaliased_frame = _make_frame(
            principal="bob",
            provider="linearb",
            operation="linear_issue_read",
            workspace="org-tfw-pilot",
            resources=frozenset({TEAM_BLD_ID}),
            arguments={"identifier": "BLD-1"},
        )
        self.assertEqual(engine.handle(unaliased_frame), BrokerReply.denied())
        self.assertEqual(len(seen), 1)

    def test_unknown_connection_unknown_op_and_effect_op_are_denied(self) -> None:
        effect_conn = _EffectConnector()
        self.writer.put("demo-slot", _fresh_val("demo"))
        self.registry.add(Connection(name="demo", connector="demo", slot="demo-slot"))
        engine = ConnectorEngine(
            self.registry,
            self.safe,
            factories={"demo": lambda _cred: effect_conn},
        )

        # Unknown connection
        r1 = engine.handle(_make_frame(provider="nope", operation="nope_read", arguments={}))
        self.assertEqual(r1, BrokerReply.denied())

        # Unknown operation
        r2 = engine.handle(_make_frame(provider="demo", operation="demo_missing", arguments={}))
        self.assertEqual(r2, BrokerReply.denied())

        # effect=True operation
        r3 = engine.handle(_make_frame(provider="demo", operation="demo_write", arguments={}))
        self.assertEqual(r3, BrokerReply.denied())
        self.assertFalse(effect_conn.called)

    def test_connector_exception_with_slot_value_is_scrubbed(self) -> None:
        planted = _fresh_val("scrub")
        self.writer.put("leaky-slot", planted)
        self.registry.add(Connection(name="leaky", connector="leaky", slot="leaky-slot"))

        for exc_cls in (RuntimeError, Unavailable):
            engine = ConnectorEngine(
                self.registry,
                self.safe,
                factories={"leaky": lambda cred, cls=exc_cls: _LeakingConnector(cred, cls)},
            )
            reply = engine.handle(
                _make_frame(provider="leaky", operation="leaky_read", arguments={})
            )
            self.assertFalse(reply.ok)
            self.assertEqual(reply.error, "unavailable")
            self.assertEqual(reply.message, "Unavailable")
            self.assertNotIn(planted, repr(reply))

    def test_empty_slot_gives_unavailable_not_denied(self) -> None:
        self.registry.add(Connection(name="github", connector="github", slot="empty-gh"))
        engine = ConnectorEngine(
            self.registry,
            self.safe,
            factories={
                "github": lambda cred: GitHubConnector(
                    _CredentialCheckingTransport(FakeTransport(GitHubFake()), cred)
                )
            },
        )
        reply = engine.handle(_make_frame())
        self.assertFalse(reply.ok)
        self.assertEqual(reply.error, "unavailable")
        self.assertEqual(reply.message, "Unavailable")

        # Default live factory also fails before network when slot is empty
        default_engine = ConnectorEngine(self.registry, self.safe)
        default_reply = default_engine.handle(_make_frame())
        self.assertFalse(default_reply.ok)
        self.assertEqual(default_reply.error, "unavailable")
        self.assertEqual(default_reply.message, "Unavailable")

    def test_safe_unavailable_message_passes_through_and_error_mapping(self) -> None:
        class _ErrorConnector(Connector):
            provider = "err"

            def __init__(self, exc) -> None:
                super().__init__(None)
                self._exc = exc

            def operations(self):
                return {
                    "err_read": Operation(
                        name="err_read",
                        description="Raises configured error.",
                        input_schema={"type": "object", "properties": {}},
                        effect=False,
                    )
                }

            def run(self, grant, operation, arguments):
                raise self._exc

        self.writer.put("err-slot", _fresh_val("err"))
        self.registry.add(Connection(name="err", connector="err", slot="err-slot"))
        frame = _make_frame(provider="err", operation="err_read", arguments={})

        for exc, expected in (
            (Unavailable("GitHub rate limited"), BrokerReply.unavailable("GitHub rate limited")),
            (Unavailable("raw upstream detail"), BrokerReply.unavailable("Unavailable")),
            (Invalid("bad"), BrokerReply.invalid()),
            (Denied("nope"), BrokerReply.denied()),
        ):
            eng = ConnectorEngine(
                self.registry,
                self.safe,
                factories={"err": lambda _c, e=exc: _ErrorConnector(e)},
            )
            self.assertEqual(eng.handle(frame), expected)

    def test_slot_owner_mismatch_is_refused_and_value_never_read(self) -> None:
        planted = _fresh_val("bpriv")
        self.writer.put("bob-private-slot", planted, owner="bob")
        self.registry.add(Connection(name="github", connector="github", slot="bob-private-slot"))

        seen_values: list[str] = []

        def make_gh(cred):
            t = _CredentialCheckingTransport(FakeTransport(GitHubFake()), cred)
            seen_values.extend(t.used_values)
            return GitHubConnector(t)

        # Wrap safe to track whether read is ever invoked
        class _SpySafe:
            def __init__(self, inner: FileSafe) -> None:
                self._inner = inner
                self.read_calls: list[tuple[str, str | None]] = []
                self.returned_values: list[str] = []

            def read(self, slot: str, *, owner: str | None = None) -> str:
                self.read_calls.append((slot, owner))
                v = self._inner.read(slot, owner=owner)
                self.returned_values.append(v)
                return v

            def describe(self, slot: str) -> SlotState:
                return self._inner.describe(slot)

        spy = _SpySafe(self.safe)
        engine = ConnectorEngine(self.registry, spy, factories={"github": make_gh})
        reply = engine.handle(_make_frame(principal="alice"))
        self.assertEqual(reply, BrokerReply.denied())
        self.assertEqual(spy.read_calls, [])
        self.assertEqual(spy.returned_values, [])

        # describe() must not report an owner-mismatched slot as set.
        desc = engine.describe()
        by_name = {c["name"]: c for c in desc["connections"]}
        self.assertFalse(by_name["github"]["slot_set"])

        # Direct safe.read with owner=None also refuses with Unavailable
        with self.assertRaises(Unavailable):
            self.safe.read("bob-private-slot", owner=None)

    def test_connection_ceiling_blocks_out_of_scope_grant_before_connector(self) -> None:
        planted = _fresh_val("ceil")
        self.writer.put("gh-ceil", planted)
        self.registry.add(
            Connection(
                name="github",
                connector="github",
                slot="gh-ceil",
                workspace="acme",
                allowed_resources=frozenset({GRANTED_REPO}),
            )
        )
        connector_called = False

        def make_gh(cred):
            nonlocal connector_called

            class _TrackedGH(GitHubConnector):
                def call(self, grant, name, arguments):
                    nonlocal connector_called
                    connector_called = True
                    return super().call(grant, name, arguments)

            return _TrackedGH(_CredentialCheckingTransport(FakeTransport(GitHubFake()), cred))

        engine = ConnectorEngine(self.registry, self.safe, factories={"github": make_gh})

        # Out-of-ceiling repository (including partial overlap) is denied and connector is never called
        for bad_resources in (
            frozenset({"acme/other-repo"}),
            frozenset({GRANTED_REPO, "acme/other-repo"}),
        ):
            bad_repo_reply = engine.handle(
                _make_frame(
                    workspace="acme",
                    resources=bad_resources,
                    arguments={"repo": "acme/other-repo"},
                )
            )
            self.assertEqual(bad_repo_reply, BrokerReply.denied())
            self.assertFalse(connector_called)

        # Out-of-ceiling workspace is denied and connector is never called
        bad_ws_reply = engine.handle(
            _make_frame(
                workspace="other-org",
                resources=frozenset({GRANTED_REPO}),
            )
        )
        self.assertEqual(bad_ws_reply, BrokerReply.denied())
        self.assertFalse(connector_called)

        # Within-ceiling grant succeeds
        ok_reply = engine.handle(_make_frame())
        self.assertTrue(ok_reply.ok)
        self.assertTrue(connector_called)

        # describe() reports ceiling boolean only, never workspace/resource contents
        desc = engine.describe()
        by_name = {c["name"]: c for c in desc["connections"]}
        self.assertTrue(by_name["github"]["ceiling"])
        encoded = json.dumps(desc)
        self.assertNotIn("acme", encoded)
        self.assertNotIn(GRANTED_REPO, encoded)

    def test_describe_contains_no_value_and_translates_operations(self) -> None:
        planted = _fresh_val("desc")
        self.writer.put("lin-bob", planted, owner="bob")
        self.registry.add(Connection(name="github", connector="github", slot="gh-unset"))
        self.registry.add(
            Connection(name="linearb", connector="linear", slot="lin-bob", owner="bob")
        )
        self.registry.add(Connection(name="demo", connector="demo", slot="demo-unset"))
        engine = ConnectorEngine(
            self.registry,
            self.safe,
            factories={
                "github": lambda cred: GitHubConnector(FakeTransport(GitHubFake())),
                "linear": lambda cred: LinearConnector(FakeTransport(LinearFake())),
                "demo": lambda cred: _EffectConnector(),
            },
        )
        desc = engine.describe()
        encoded = json.dumps(desc)
        self.assertNotIn(planted, encoded)

        by_name = {c["name"]: c for c in desc["connections"]}
        self.assertEqual(set(by_name), {"demo", "github", "linearb"})

        self.assertFalse(by_name["github"]["slot_set"])
        self.assertIsNone(by_name["github"]["owner"])
        self.assertFalse(by_name["github"]["ceiling"])
        gh_ops = {op["name"] for op in by_name["github"]["operations"]}
        self.assertIn("github_repo_read", gh_ops)

        self.assertTrue(by_name["linearb"]["slot_set"])
        self.assertEqual(by_name["linearb"]["owner"], "bob")
        self.assertFalse(by_name["linearb"]["ceiling"])
        lin_ops = {op["name"] for op in by_name["linearb"]["operations"]}
        self.assertIn("linearb_issue_read", lin_ops)
        self.assertNotIn("linear_issue_read", lin_ops)

        # effect=True operations are excluded from describe
        demo_ops = {op["name"] for op in by_name["demo"]["operations"]}
        self.assertEqual(demo_ops, {"demo_read"})

    def test_requires_any_enforced_by_broker_engine_and_alias(self) -> None:
        self.writer.put("svc-slot", _fresh_val("svc"))
        self.registry.add(
            Connection(
                name="svcalias",
                connector="svc",
                slot="svc-slot",
                workspace="org1",
                allowed_resources=frozenset({"public-team", "billing-admin"}),
            )
        )
        called = False
        safe_reads: list[str] = []

        class _SpySafe:
            def __init__(self, inner: FileSafe) -> None:
                self._inner = inner

            def read(self, slot: str, *, owner: str | None = None) -> str:
                safe_reads.append(slot)
                return self._inner.read(slot, owner=owner)

            def describe(self, slot: str) -> SlotState:
                return self._inner.describe(slot)

        class _Svc(Connector):
            provider = "svc"

            def __init__(self, cred) -> None:
                super().__init__(None)
                self._cred = cred

            def operations(self):
                return {
                    "svc_admin_read": Operation(
                        name="svc_admin_read",
                        description="Requires billing-admin.",
                        input_schema={"type": "object", "properties": {}},
                        effect=False,
                        requires_any=frozenset({"billing-admin"}),
                    )
                }

            def run(self, grant, operation, arguments):
                nonlocal called
                called = True
                _ = self._cred()
                return {"ok": True}

        engine = ConnectorEngine(
            self.registry, _SpySafe(self.safe), factories={"svc": lambda c: _Svc(c)}
        )

        # describe() keeps reporting requires_any.
        desc = engine.describe()
        by_name = {c["name"]: c for c in desc["connections"]}
        self.assertEqual(by_name["svcalias"]["operations"][0]["requires_any"], ["billing-admin"])

        # Missing required resource is denied before reading key or calling connector.
        denied_frame = _make_frame(
            provider="svcalias",
            operation="svcalias_admin_read",
            workspace="org1",
            resources=frozenset({"public-team"}),
            arguments={},
        )
        self.assertEqual(engine.handle(denied_frame), BrokerReply.denied())
        self.assertFalse(called)
        self.assertEqual(safe_reads, [])

        # AliasedConnector.call directly enforces requires_any as well.
        aliased = AliasedConnector("svcalias", _Svc(lambda: "x"))
        with self.assertRaises(Denied):
            aliased.call(denied_frame.grant, "svcalias_admin_read", {})
        self.assertFalse(called)

        # Grant holding the required resource succeeds.
        ok_frame = _make_frame(
            provider="svcalias",
            operation="svcalias_admin_read",
            workspace="org1",
            resources=frozenset({"billing-admin"}),
            arguments={},
        )
        self.assertEqual(engine.handle(ok_frame), BrokerReply(ok=True, result={"ok": True}))
        self.assertTrue(called)
        self.assertEqual(safe_reads, ["svc-slot"])

    def test_default_connector_timeout_fits_inside_default_link_timeout(self) -> None:
        from licit.broker import _DeadlineTransport

        gh = DEFAULT_FACTORIES["github"](lambda: "x")
        lin = DEFAULT_FACTORIES["linear"](lambda: "x")
        link = SignedHttpLink("https://broker.example", PrivateKey.generate(), audience="broker")
        self.assertLess(gh.transport.timeout, link._timeout_s)
        self.assertLess(lin.transport.timeout, link._timeout_s)

        # Multi-send calls share one total monotonic budget.
        class _SlowInner(Transport):
            def __init__(self) -> None:
                self.timeout = 10.0
                self.seen_timeouts: list[float] = []

            def send(self, method, path, *, query=None, body=None, headers=None):
                self.seen_timeouts.append(float(self.timeout))
                time.sleep(0.06)
                return 200, {}

        inner = _SlowInner()
        capped = _DeadlineTransport(inner, budget_s=0.1)
        capped.send("GET", "/p1")
        capped.send("GET", "/p2")
        with self.assertRaises(Unavailable):
            capped.send("GET", "/p3")
        self.assertLess(inner.seen_timeouts[1], inner.seen_timeouts[0])


@unittest.skipUnless(HAVE_CRYPTO, "needs the pinned cryptography package")
class BrokerAdminTest(unittest.TestCase):
    def test_init_plants_canary_and_refuses_key_argument(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp) / "data"
            key_file = Path(tmp) / "broker.key"

            out = io.StringIO()
            err = io.StringIO()
            rc = broker_admin_main(
                ["--data", str(data_dir), "--key-file", str(key_file), "init"],
                stdout=out,
                stderr=err,
            )
            self.assertEqual(rc, 0)
            self.assertEqual(stat.S_IMODE(key_file.stat().st_mode), 0o600)

            safe = FileSafe(data_dir / "safe", key_file)
            canary = safe.read(CANARY_SLOT)
            self.assertTrue(canary.startswith(CANARY_PREFIX))
            self.assertGreater(len(canary), len(CANARY_PREFIX))

            # Add, list, and remove connections (including ceiling flags)
            rc = broker_admin_main(
                [
                    "--data",
                    str(data_dir),
                    "--key-file",
                    str(key_file),
                    "conn",
                    "add",
                    "--name",
                    "github",
                    "--connector",
                    "github",
                    "--slot",
                    "gh-main",
                    "--workspace",
                    "acme",
                    "--resources",
                    f"{GRANTED_REPO},acme/docs",
                ],
                stdout=out,
                stderr=err,
            )
            self.assertEqual(rc, 0)
            reg = ConnectionRegistry(data_dir / "connections.json")
            added = reg.get("github")
            assert added is not None
            self.assertEqual(added.workspace, "acme")
            self.assertEqual(
                added.allowed_resources,
                frozenset({GRANTED_REPO, "acme/docs"}),
            )

            # Key file anywhere inside --data is refused (not just inside data/safe)
            bad_key_err = io.StringIO()
            rc_bad_key = broker_admin_main(
                [
                    "--data",
                    str(data_dir),
                    "--key-file",
                    str(data_dir / "safe.key"),
                    "init",
                ],
                stdout=io.StringIO(),
                stderr=bad_key_err,
            )
            self.assertEqual(rc_bad_key, 1)
            self.assertIn("data", bad_key_err.getvalue().lower())
            self.assertFalse((data_dir / "safe.key").exists())

            list_out = io.StringIO()
            rc = broker_admin_main(
                ["--data", str(data_dir), "--key-file", str(key_file), "conn", "list"],
                stdout=list_out,
                stderr=err,
            )
            self.assertEqual(rc, 0)
            self.assertIn("github", list_out.getvalue())

            slot_out = io.StringIO()
            rc = broker_admin_main(
                ["--data", str(data_dir), "--key-file", str(key_file), "slot", "list"],
                stdout=slot_out,
                stderr=err,
            )
            self.assertEqual(rc, 0)
            self.assertIn(CANARY_SLOT, slot_out.getvalue())
            self.assertNotIn(canary, slot_out.getvalue())

            rc = broker_admin_main(
                [
                    "--data",
                    str(data_dir),
                    "--key-file",
                    str(key_file),
                    "conn",
                    "remove",
                    "github",
                ],
                stdout=out,
                stderr=err,
            )
            self.assertEqual(rc, 0)

            # Refuses key passed as an argument
            for bad_flag in ("--value", "--key", "--secret", "--token"):
                err_buf = io.StringIO()
                with contextlib.redirect_stderr(err_buf):
                    with self.assertRaises(SystemExit) as sysexit:
                        broker_admin_main(
                            [
                                "--data",
                                str(data_dir),
                                "--key-file",
                                str(key_file),
                                "slot",
                                "paste",
                                "--slot",
                                "gh-main",
                                bad_flag,
                                _fresh_val("arg"),
                            ]
                        )
                self.assertEqual(sysexit.exception.code, 2)

    def test_slot_paste_command_saves_value_through_page(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp) / "data"
            key_file = Path(tmp) / "broker.key"
            self.assertEqual(
                broker_admin_main(
                    ["--data", str(data_dir), "--key-file", str(key_file), "init"],
                    stdout=io.StringIO(),
                    stderr=io.StringIO(),
                ),
                0,
            )

            sample = _fresh_val("adminpaste")
            url_ready = threading.Event()
            captured_url: list[str] = []
            rc_holder: list[int] = []

            class _Stream(io.StringIO):
                def write(self, s: str) -> int:
                    n = super().write(s)
                    for line in self.getvalue().splitlines():
                        if line.startswith("http://127.0.0.1:") and not captured_url:
                            captured_url.append(line.strip())
                            url_ready.set()
                    return n

            out_stream = _Stream()
            err_stream = io.StringIO()

            def run_paste() -> None:
                rc_holder.append(
                    broker_admin_main(
                        [
                            "--data",
                            str(data_dir),
                            "--key-file",
                            str(key_file),
                            "slot",
                            "paste",
                            "--slot",
                            "gh-admin",
                            "--ttl",
                            "5",
                        ],
                        stdout=out_stream,
                        stderr=err_stream,
                    )
                )

            worker = threading.Thread(target=run_paste)
            worker.start()
            self.assertTrue(url_ready.wait(timeout=3.0))

            parsed = urllib.parse.urlsplit(captured_url[0])
            conn = http.client.HTTPConnection("127.0.0.1", parsed.port, timeout=5)
            try:
                conn.request("GET", parsed.path)
                get_resp = conn.getresponse()
                form_html = get_resp.read()
                self.assertEqual(get_resp.status, 200)
                match = re.search(rb'name="csrf"\s+value="([^"]+)"', form_html)
                self.assertIsNotNone(match)
                assert match is not None
                csrf_val = match.group(1).decode("ascii")
            finally:
                conn.close()

            conn = http.client.HTTPConnection("127.0.0.1", parsed.port, timeout=5)
            try:
                body = urllib.parse.urlencode({"value": sample, "csrf": csrf_val}).encode("utf-8")
                conn.request(
                    "POST",
                    parsed.path,
                    body=body,
                    headers={"Content-Type": "application/x-www-form-urlencoded"},
                )
                resp = conn.getresponse()
                reply_bytes = resp.read()
                self.assertEqual(resp.status, 200)
                self.assertEqual(reply_bytes.decode("utf-8"), "Saved. You can close this tab.")
            finally:
                conn.close()

            worker.join(timeout=5.0)
            self.assertEqual(rc_holder, [0])
            safe = FileSafe(data_dir / "safe", key_file)
            self.assertEqual(safe.read("gh-admin"), sample)
            self.assertNotIn(sample, out_stream.getvalue())
            self.assertNotIn(sample, err_stream.getvalue())
            # Non-TTY stdout triggers an agent warning on stderr
            self.assertIn("agent", err_stream.getvalue().lower())

    def test_slot_paste_bind_all_prints_warning(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp) / "data"
            key_file = Path(tmp) / "broker.key"
            self.assertEqual(
                broker_admin_main(
                    ["--data", str(data_dir), "--key-file", str(key_file), "init"],
                    stdout=io.StringIO(),
                    stderr=io.StringIO(),
                ),
                0,
            )
            out = io.StringIO()
            err = io.StringIO()
            rc = broker_admin_main(
                [
                    "--data",
                    str(data_dir),
                    "--key-file",
                    str(key_file),
                    "slot",
                    "paste",
                    "--slot",
                    "gh-bind",
                    "--bind-all",
                    "--port",
                    "0",
                    "--ttl",
                    "0.05",
                ],
                stdout=out,
                stderr=err,
            )
            self.assertEqual(rc, 1)
            self.assertIn("127.0.0.1", err.getvalue())
            self.assertIn("http://127.0.0.1:", out.getvalue())

    def test_init_symlinks_0700_parents_and_paste_canary_owner_and_corrupt_list(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            # 1. init refuses symlinked --data without modifying target mode.
            real_target = base / "real-target"
            real_target.mkdir(mode=0o755)
            os.chmod(real_target, 0o755)
            link_data = base / "link-data"
            link_data.symlink_to(real_target)
            rc = broker_admin_main(
                ["--data", str(link_data), "--key-file", str(base / "k1.key"), "init"],
                stdout=io.StringIO(),
                stderr=io.StringIO(),
            )
            self.assertEqual(rc, 1)
            self.assertEqual(stat.S_IMODE(real_target.stat().st_mode), 0o755)

            # 2. init creates missing key_file parent with 0700.
            data_dir = base / "vault"
            key_parent = base / "keys-nested" / "sub"
            key_file = key_parent / "broker.key"
            rc = broker_admin_main(
                ["--data", str(data_dir), "--key-file", str(key_file), "init"],
                stdout=io.StringIO(),
                stderr=io.StringIO(),
            )
            self.assertEqual(rc, 0)
            self.assertEqual(stat.S_IMODE((base / "keys-nested").stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(key_parent.stat().st_mode), 0o700)

            # 3. conn add before init creates --data with 0700.
            early_data = base / "early-data"
            rc = broker_admin_main(
                [
                    "--data",
                    str(early_data),
                    "--key-file",
                    str(key_file),
                    "conn",
                    "add",
                    "--name",
                    "gh",
                    "--connector",
                    "github",
                    "--slot",
                    "gh-slot",
                ],
                stdout=io.StringIO(),
                stderr=io.StringIO(),
            )
            self.assertEqual(rc, 0)
            self.assertEqual(stat.S_IMODE(early_data.stat().st_mode), 0o700)

            # 4. slot paste refuses CANARY_SLOT and owner mismatch against connections.json.
            rc = broker_admin_main(
                [
                    "--data",
                    str(data_dir),
                    "--key-file",
                    str(key_file),
                    "conn",
                    "add",
                    "--name",
                    "linbob",
                    "--connector",
                    "linear",
                    "--slot",
                    "lin-bob",
                    "--owner",
                    "bob",
                ],
                stdout=io.StringIO(),
                stderr=io.StringIO(),
            )
            self.assertEqual(rc, 0)
            rc_canary = broker_admin_main(
                [
                    "--data",
                    str(data_dir),
                    "--key-file",
                    str(key_file),
                    "slot",
                    "paste",
                    "--slot",
                    CANARY_SLOT,
                    "--ttl",
                    "0.1",
                ],
                stdout=io.StringIO(),
                stderr=io.StringIO(),
            )
            self.assertEqual(rc_canary, 1)

            rc_mismatch = broker_admin_main(
                [
                    "--data",
                    str(data_dir),
                    "--key-file",
                    str(key_file),
                    "slot",
                    "paste",
                    "--slot",
                    "lin-bob",
                    "--ttl",
                    "0.1",
                ],
                stdout=io.StringIO(),
                stderr=io.StringIO(),
            )
            self.assertEqual(rc_mismatch, 1)

            # 5. slot list survives a corrupt .sealed file without traceback.
            corrupt = data_dir / "safe" / "broken-slot.sealed"
            corrupt.write_bytes(b"")
            os.chmod(corrupt, 0o600)
            list_out = io.StringIO()
            list_err = io.StringIO()
            rc_list = broker_admin_main(
                ["--data", str(data_dir), "--key-file", str(key_file), "slot", "list"],
                stdout=list_out,
                stderr=list_err,
            )
            self.assertEqual(rc_list, 0, list_err.getvalue())
            self.assertIn("broken-slot\tset=False", list_out.getvalue())


if __name__ == "__main__":
    unittest.main()
