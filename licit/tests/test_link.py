"""Tests for the signed link between front and engine (`ledger`, `engine_server`, `link`)."""

from __future__ import annotations

import contextlib
import http.client
import io
import json
import os
import socket
import sqlite3
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from connectors.base import Grant
from licit import wire
from licit.engine_server import EngineServer
from licit.ledger import Ledger, LedgerUnavailable
from licit.link import LinkError, SignedHttpLink, reply_from_wire, reply_to_wire
from licit.ports import AdmittedFrame, BrokerLink, BrokerReply
from licit.signing import HAVE_CRYPTO, KEY_ID_HEX, PrivateKey, key_id

BASE_NOW = 1_797_400_020


def _ref() -> str:
    return os.urandom(16).hex()


def _grant(principal: str = "alice", provider: str = "github") -> Grant:
    return Grant(
        principal=principal,
        provider=provider,
        workspace="acme",
        resources=frozenset({"acme/tacit"}),
    )


def _frame(**over: Any) -> AdmittedFrame:
    base: dict[str, Any] = {
        "op_ref": _ref(),
        "principal": "alice",
        "operation": "github_repo_read",
        "arguments": {"repo": "acme/tacit"},
        "grant": _grant(),
        "grant_version": 1,
    }
    base.update(over)
    return AdmittedFrame(**base)


class _Clock:
    def __init__(self, now: float = float(BASE_NOW)) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now


class _FakeEngine:
    def __init__(self, handler: Any = None) -> None:
        self._handler = handler
        self._lock = threading.Lock()
        self.calls: list[AdmittedFrame] = []

    def handle(self, frame: AdmittedFrame) -> BrokerReply:
        with self._lock:
            self.calls.append(frame)
        if self._handler is not None:
            return self._handler(frame)
        return BrokerReply(ok=True, result={"repo": frame.arguments.get("repo", ""), "ok": True})


class _BrokenLedger:
    def claim(self, ref: str, exp: int, now: int) -> bool:
        raise LedgerUnavailable("disk offline")

    def refuse(self, reason: str, *, kid: str | None, now: int) -> None:
        raise LedgerUnavailable("disk offline")

    def record(
        self, ref: str, principal: str, operation: str, outcome: str, *, now: int
    ) -> None:
        raise LedgerUnavailable("disk offline")

    def counts(self) -> dict[str, int]:
        raise LedgerUnavailable("disk offline")


def _raw_post(
    address: tuple[str, int],
    path: str,
    body: bytes,
    *,
    headers: dict[str, str] | None = None,
) -> tuple[int, bytes]:
    conn = http.client.HTTPConnection(address[0], address[1], timeout=5.0)
    try:
        hdrs = {"Content-Type": "application/json"}
        if headers is not None:
            hdrs = headers
        conn.request("POST", path, body=body, headers=hdrs)
        resp = conn.getresponse()
        return resp.status, resp.read()
    finally:
        conn.close()


def _raw_request(address: tuple[str, int], method: str, path: str) -> tuple[int, bytes]:
    conn = http.client.HTTPConnection(address[0], address[1], timeout=5.0)
    try:
        conn.request(method, path)
        resp = conn.getresponse()
        return resp.status, resp.read()
    finally:
        conn.close()


class _StubServer:
    """Tiny local HTTP server for link fault tests (garbage, redirect, slow, huge)."""

    def __init__(self, handler_cls: type[BaseHTTPRequestHandler]) -> None:
        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
        self._httpd.daemon_threads = True
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)

    @property
    def url(self) -> str:
        host, port = self._httpd.server_address[:2]
        return f"http://{host}:{port}"

    def __enter__(self) -> _StubServer:
        self._thread.start()
        return self

    def __exit__(self, *_: Any) -> None:
        self._httpd.shutdown()
        self._thread.join(timeout=5.0)
        self._httpd.server_close()


class LedgerTest(unittest.TestCase):
    def test_file_permissions_and_refuses_readable_by_others(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "ledger.sqlite"
            ledger = Ledger(path)
            ledger.close()
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)

            for bad_mode in (0o644, 0o640, 0o604, 0o660):
                os.chmod(path, bad_mode)
                with self.assertRaises(PermissionError):
                    Ledger(path)

            os.chmod(path, 0o600)
            link_path = Path(tmp) / "ledger.link"
            link_path.symlink_to(path)
            with self.assertRaises((PermissionError, OSError)):
                Ledger(link_path)

            reopened = Ledger(path)
            reopened.close()

    def test_claim_prunes_only_after_exp_plus_60(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "ledger.sqlite"
            mono = _Clock(100.0)
            with Ledger(path, mono_clock=mono) as ledger:
                ref = _ref()
                exp = BASE_NOW + 30
                self.assertTrue(ledger.claim(ref, exp, BASE_NOW))
                self.assertFalse(ledger.claim(ref, exp, BASE_NOW + 10))
                # Kept at exp + 60 even when monotonic time matches.
                mono.now = 190.0
                self.assertFalse(ledger.claim(ref, exp, exp + 60))
                # Wall clock alone past exp + 60 does not prune while monotonic clock has not elapsed.
                self.assertFalse(ledger.claim(ref, exp + 200, exp + 61))
                # Monotonic clock alone past 90s does not prune while wall clock is still within keep_until.
                mono.now = 191.0
                self.assertFalse(ledger.claim(ref, exp + 200, exp + 60))
                # Pruned once BOTH wall clock and monotonic clock are past exp + 60.
                self.assertTrue(ledger.claim(ref, exp + 200, exp + 61))

    def test_claim_refuses_expired_exp_and_survives_clock_rollback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "ledger.sqlite"
            mono = _Clock(50.0)
            with Ledger(path, mono_clock=mono) as ledger:
                self.assertFalse(ledger.claim(_ref(), exp=100, now=100))
                self.assertFalse(ledger.claim(_ref(), exp=100, now=200))

                ref_a = _ref()
                self.assertTrue(ledger.claim(ref_a, exp=1030, now=1000))
                # Wall clock steps forward past exp + 60, another frame is claimed.
                mono.now = 55.0
                self.assertTrue(ledger.claim(_ref(), exp=1130, now=1100))
                # Wall clock steps back to 1015 while ref_a (exp=1030) is still valid.
                mono.now = 56.0
                self.assertFalse(ledger.claim(ref_a, exp=1030, now=1015))

            # Restart: claim loaded from earlier process counts monotonic age from this process's start.
            mono2 = _Clock(0.0)
            with Ledger(path, mono_clock=mono2) as restarted:
                mono2.now = 10.0
                self.assertTrue(restarted.claim(_ref(), exp=1230, now=1200))
                mono2.now = 11.0
                self.assertFalse(restarted.claim(ref_a, exp=1030, now=1015))
                # After monotonic age exceeds keep_for (90s) AND wall clock is past keep_until, it prunes.
                mono2.now = 91.0
                self.assertTrue(restarted.claim(ref_a, exp=1230, now=1200))

    def test_multiprocess_claim_runs_once(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "mp.sqlite"
            Ledger(path).close()
            ref = _ref()
            gw_root = Path(__file__).resolve().parents[2]
            code = (
                "import sys; from licit.ledger import Ledger; "
                "l = Ledger(sys.argv[1]); "
                "print('1' if l.claim(sys.argv[2], int(sys.argv[3]), int(sys.argv[4])) else '0'); "
                "l.close()"
            )
            procs = [
                subprocess.Popen(
                    [sys.executable, "-c", code, str(path), ref, str(BASE_NOW + 30), str(BASE_NOW)],
                    cwd=str(gw_root),
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                )
                for _ in range(4)
            ]
            outputs = []
            for p in procs:
                out, err = p.communicate(timeout=15)
                self.assertEqual(p.returncode, 0, err.decode("utf-8", "replace"))
                outputs.append(out.decode("ascii").strip())
            self.assertEqual(outputs.count("1"), 1)
            self.assertEqual(outputs.count("0"), 3)

    def test_receipts_counts_and_validation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "ledger.sqlite"
            with Ledger(path) as ledger:
                kid = "0" * KEY_ID_HEX
                ref = _ref()
                ledger.refuse("unsigned", kid=None, now=BASE_NOW)
                ledger.refuse("bad_signature", kid=kid, now=BASE_NOW + 1)
                ledger.refuse("bad_signature", kid=kid, now=BASE_NOW + 2)
                ledger.record(ref, "alice", "github_repo_read", "ok", now=BASE_NOW + 3)

                self.assertEqual(ledger.counts(), {"unsigned": 1, "bad_signature": 2})
                items = ledger.recent(10)
                self.assertEqual(len(items), 4)
                self.assertEqual(items[0]["kind"], "op")
                self.assertEqual(items[0]["outcome"], "ok")
                self.assertEqual(items[0]["ref"], ref)
                self.assertEqual(items[1]["kind"], "refusal")
                self.assertEqual(items[1]["reason"], "bad_signature")
                self.assertEqual(items[1]["kid"], kid)

                with self.assertRaises(ValueError):
                    ledger.refuse("not_a_reason", kid=None, now=BASE_NOW)
                with self.assertRaises(ValueError):
                    ledger.record(ref, "alice", "op", "weird", now=BASE_NOW)
                with self.assertRaises(ValueError):
                    ledger.recent(0)

    def test_max_receipts_and_refusals_per_minute_bounds(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bounded.sqlite"
            for bad in (0, -1, True):
                with self.assertRaises(ValueError):
                    Ledger(path, max_receipts=bad)
                with self.assertRaises(ValueError):
                    Ledger(path, max_refusals_per_minute=bad)

            # Cap rows at 5 per kind and refusals/min per bucket at 3.
            with Ledger(path, max_receipts=5, max_refusals_per_minute=3) as ledger:
                # 6 unsigned refusals in same minute: only 3 rows written, all 6 counted.
                for i in range(6):
                    ledger.refuse("unsigned", kid=None, now=BASE_NOW)
                self.assertEqual(len(ledger.recent(50)), 3)
                # Separate bucket ("expired", kid=None) still gets its own rows (trimmed to 5 refusal rows).
                for i in range(4):
                    ledger.refuse("expired", kid=None, now=BASE_NOW)
                self.assertEqual(len(ledger.recent(50)), 5)
                self.assertEqual(ledger.counts(), {"unsigned": 6, "expired": 4})

                # Next minute opens a fresh refusal-row window.
                ledger.refuse("bad_signature", kid=None, now=BASE_NOW + 60)
                self.assertEqual(len(ledger.recent(50)), 5)
                self.assertEqual(
                    ledger.counts(), {"unsigned": 6, "expired": 4, "bad_signature": 1}
                )

                # Adding 6 op records trims op rows separately from refusal rows (up to 5 each).
                refs = [_ref() for _ in range(6)]
                for idx, ref in enumerate(refs):
                    ledger.record(ref, "alice", "github_repo_read", "ok", now=BASE_NOW + 61 + idx)
                rows = ledger.recent(50)
                op_rows = [r for r in rows if r["kind"] == "op"]
                refusal_rows = [r for r in rows if r["kind"] == "refusal"]
                self.assertEqual(len(op_rows), 5)
                self.assertEqual(len(refusal_rows), 5)
                self.assertEqual([r["ref"] for r in op_rows], list(reversed(refs[1:])))
                self.assertEqual(
                    ledger.counts(), {"unsigned": 6, "expired": 4, "bad_signature": 1}
                )

            # Reopening preserves both the bounded rows and the full refusal counts.
            with Ledger(path, max_receipts=5, max_refusals_per_minute=3) as reopened:
                rows = reopened.recent(50)
                self.assertEqual(len([r for r in rows if r["kind"] == "op"]), 5)
                self.assertEqual(len([r for r in rows if r["kind"] == "refusal"]), 5)
                self.assertEqual(
                    reopened.counts(), {"unsigned": 6, "expired": 4, "bad_signature": 1}
                )

    def test_malformed_flood_bucketing_monotonic_window_separate_trim_and_pending_flush(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "f06.sqlite"
            with Ledger(
                path,
                max_receipts=4,
                max_refusals_per_minute=3,
                pending_flush_s=0.1,
            ) as ledger:
                # Record an op receipt first; a refusal flood must never evict it.
                op_ref = _ref()
                ledger.record(op_ref, "alice", "github_repo_read", "ok", now=BASE_NOW)

                # Flood unsigned malformed noise past the bucket cap.
                for _ in range(8):
                    ledger.refuse("malformed", kid=None, now=BASE_NOW)

                # Keyed bad_signature refusal is in its own bucket and is NOT hidden.
                kid = "a" * KEY_ID_HEX
                ledger.refuse("bad_signature", kid=kid, now=BASE_NOW + 1)
                recent_rows = ledger.recent(20)
                reasons = [(r.get("reason"), r.get("kid")) for r in recent_rows if r["kind"] == "refusal"]
                self.assertIn(("bad_signature", kid), reasons)
                self.assertIn(op_ref, [r.get("ref") for r in recent_rows if r["kind"] == "op"])

                # Advance into minute +1, then pass an older minute: window must NOT move backwards.
                for _ in range(4):
                    ledger.refuse("malformed", kid=None, now=BASE_NOW + 60)
                rows_before_back = len([r for r in ledger.recent(20) if r["kind"] == "refusal"])
                # Even if an older timestamp arrives, the bucket cap in current window stays saturated.
                ledger.refuse("malformed", kid=None, now=BASE_NOW)
                ledger.refuse("malformed", kid=None, now=BASE_NOW + 61)
                # Flood more into pending without calling counts() or close(); verify disk flush within ~1s.
                for _ in range(5):
                    ledger.refuse("unsigned", kid=None, now=BASE_NOW + 61)
                # Wait briefly past pending_flush_s (0.1s) and inspect SQLite directly (simulating crash).
                time.sleep(0.3)
                ro = sqlite3.connect(str(path))
                try:
                    persisted = dict(ro.execute("SELECT reason, total FROM refusal_counts").fetchall())
                finally:
                    ro.close()
                self.assertEqual(persisted.get("malformed"), 14)
                self.assertEqual(persisted.get("unsigned"), 5)
                self.assertEqual(persisted.get("bad_signature"), 1)
                self.assertLessEqual(rows_before_back, 4)

    def test_closed_or_corrupt_ledger_raises_unavailable(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "ledger.sqlite"
            ledger = Ledger(path)
            ledger.close()
            with self.assertRaises(LedgerUnavailable):
                ledger.claim(_ref(), BASE_NOW + 30, BASE_NOW)
            with self.assertRaises(LedgerUnavailable):
                ledger.refuse("unsigned", kid=None, now=BASE_NOW)
            with self.assertRaises(LedgerUnavailable):
                ledger.record(_ref(), "alice", "op", "ok", now=BASE_NOW)
            with self.assertRaises(LedgerUnavailable):
                ledger.counts()

            bad = Path(tmp) / "corrupt.sqlite"
            fd = os.open(bad, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                os.write(fd, b"not a sqlite database file")
            finally:
                os.close(fd)
            with self.assertRaises(LedgerUnavailable):
                Ledger(bad)


class ReplyWireTest(unittest.TestCase):
    def test_round_trip(self) -> None:
        cases = [
            BrokerReply(ok=True, result={"name": "tacit", "count": 2}),
            BrokerReply.denied(),
            BrokerReply.invalid(),
            BrokerReply.unavailable(),
            BrokerReply.unavailable("Reply too large", reason="reply_too_large"),
            BrokerReply.unavailable("Unavailable", reason="broker_fault"),
            BrokerReply(ok=False, error="unavailable"),
        ]
        for reply in cases:
            wire_obj = reply_to_wire(reply)
            self.assertEqual(reply_from_wire(wire_obj), reply)

    def test_strict_rejections(self) -> None:
        bad_shapes: list[Any] = [
            None,
            [],
            "ok",
            {},
            {"ok": 1, "result": {}},
            {"ok": True},
            {"ok": True, "result": []},
            {"ok": True, "result": {}, "extra": 1},
            {"ok": True, "result": {}, "error": None},
            {"ok": False},
            {"ok": False, "error": "nope"},
            {"ok": False, "error": "denied", "result": {}},
            {"ok": False, "error": "denied", "extra": 1},
            {"ok": False, "error": "denied", "message": "Unavailable"},
            {"ok": False, "error": "invalid", "reason": "broker_fault"},
            {"ok": False, "error": "unavailable", "reason": "unknown"},
            {"ok": False, "error": "unavailable", "message": 123},
            {"ok": False, "error": "unavailable", "message": "not in safe allowlist"},
            {"ok": False, "error": "unavailable", "extra": True},
        ]
        for bad in bad_shapes:
            with self.assertRaises(ValueError, msg=repr(bad)):
                reply_from_wire(bad)


@unittest.skipUnless(HAVE_CRYPTO, "needs the pinned cryptography package")
class SignedLinkTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.ledger_path = Path(self.tmp.name) / "engine.sqlite"
        self.ledger = Ledger(self.ledger_path)
        self.key = PrivateKey.generate()
        self.kid = key_id(self.key.public_bytes())
        self.trusted = {self.kid: self.key.public_bytes()}
        self.clock = _Clock(float(BASE_NOW))
        self.engine = _FakeEngine()
        self.description = {
            "connections": [{"name": "github", "connector": "github", "is_set": True}]
        }
        self.server = EngineServer(
            self.engine,
            audience="broker",
            trusted_keys=self.trusted,
            ledger=self.ledger,
            describe=lambda: self.description,
            bind=("127.0.0.1", 0),
            clock=self.clock,
        )
        self.server.start()
        host, port = self.server.address
        self.url = f"http://{host}:{port}"
        self.link = SignedHttpLink(
            self.url,
            self.key,
            audience="broker",
            allow_plain_http=True,
            clock=self.clock,
        )

    def tearDown(self) -> None:
        self.server.stop()
        self.ledger.close()
        self.tmp.cleanup()

    def test_1_check_2_the_five_bad_frames(self) -> None:
        # First run one valid frame so we have a used frame to replay.
        used_frame = _frame()
        used_body = wire.seal_op(self.key, used_frame, audience="broker", now=BASE_NOW)
        status, _ = _raw_post(self.server.address, "/frame", used_body)
        self.assertEqual(status, 200)
        self.assertEqual(len(self.engine.calls), 1)
        calls_before = len(self.engine.calls)

        # Build the five bad frames using the flat v2 frame shape (kid, payload, sig, args).
        fresh_good = wire.seal_op(self.key, _frame(), audience="broker", now=BASE_NOW)
        outer = json.loads(fresh_good)

        # 1. Unsigned
        unsigned = dict(outer)
        del unsigned["sig"]
        unsigned_body = json.dumps(unsigned).encode("ascii")

        # 2. Signed with a key the server doesn't trust
        other_key = PrivateKey.generate()
        wrong_key_body = wire.seal_op(other_key, _frame(), audience="broker", now=BASE_NOW)

        # 3. Replay of a frame that already ran
        replay_body = used_body

        # 4. Valid frame whose arguments were changed (flat base64url args field)
        tampered_body = json.dumps(
            {**outer, "args": wire.b64u(b'{"repo":"acme/other"}')}
        ).encode("ascii")

        # 5. Frame past its 30-second expiry
        expired_body = wire.seal_op(self.key, _frame(), audience="broker", now=BASE_NOW - 30)

        cases = [
            ("unsigned", unsigned_body, self.kid),
            ("unknown_key", wrong_key_body, key_id(other_key.public_bytes())),
            ("replayed", replay_body, self.kid),
            ("args_mismatch", tampered_body, self.kid),
            ("expired", expired_body, self.kid),
        ]

        bodies: list[bytes] = []
        for expected_reason, body, expected_kid in cases:
            before_count = self.ledger.counts().get(expected_reason, 0)
            status, resp_body = _raw_post(self.server.address, "/frame", body)
            self.assertEqual(status, 403, expected_reason)
            self.assertEqual(resp_body, b'{"ok":false,"error":"denied"}', expected_reason)
            bodies.append(resp_body)
            self.assertEqual(len(self.engine.calls), calls_before, expected_reason)
            self.assertEqual(
                self.ledger.counts().get(expected_reason, 0), before_count + 1, expected_reason
            )
            newest = self.ledger.recent(1)[0]
            self.assertEqual(newest["kind"], "refusal", expected_reason)
            self.assertEqual(newest["reason"], expected_reason, expected_reason)
            self.assertEqual(newest["kid"], expected_kid, expected_reason)

        # Every refusal body is byte-identical.
        self.assertEqual(len(set(bodies)), 1)

        # Also verify bad_signature (trusted kid, wrong signer).
        payload_bytes = wire.b64u_decode(outer["payload"])
        bad_sig_body = json.dumps(
            {**outer, "sig": wire.b64u(other_key.sign(wire.FRAME_DOMAIN + payload_bytes))}
        ).encode("ascii")
        status, resp_body = _raw_post(self.server.address, "/frame", bad_sig_body)
        self.assertEqual(status, 403)
        self.assertEqual(resp_body, bodies[0])
        self.assertEqual(len(self.engine.calls), calls_before)
        self.assertEqual(self.ledger.counts().get("bad_signature", 0), 1)
        self.assertEqual(self.ledger.recent(1)[0]["kid"], self.kid)

    def test_2_good_frame_runs_once_via_signed_link(self) -> None:
        self.assertIsInstance(self.link, BrokerLink)
        frame = _frame(arguments={"repo": "acme/tacit"})
        reply = self.link.call(frame)
        self.assertTrue(reply.ok)
        self.assertEqual(reply.result, {"repo": "acme/tacit", "ok": True})
        self.assertEqual(len(self.engine.calls), 1)
        self.assertEqual(self.engine.calls[0], frame)

        # Ledger recorded the op receipt.
        recent = self.ledger.recent(5)
        self.assertEqual(len(recent), 1)
        self.assertEqual(recent[0]["kind"], "op")
        self.assertEqual(recent[0]["ref"], frame.op_ref)
        self.assertEqual(recent[0]["principal"], frame.principal)
        self.assertEqual(recent[0]["operation"], frame.operation)
        self.assertEqual(recent[0]["outcome"], "ok")

        # An explicit 200 denied reply from the engine becomes BrokerReply.denied().
        self.server.stop()
        denying_engine = _FakeEngine(handler=lambda _f: BrokerReply.denied())
        self.server = EngineServer(
            denying_engine,
            audience="broker",
            trusted_keys=self.trusted,
            ledger=self.ledger,
            describe=lambda: self.description,
            bind=("127.0.0.1", 0),
            clock=self.clock,
        )
        self.server.start()
        host, port = self.server.address
        link = SignedHttpLink(
            f"http://{host}:{port}",
            self.key,
            audience="broker",
            allow_plain_http=True,
            clock=self.clock,
        )
        self.assertEqual(link.call(_frame()), BrokerReply.denied())

    def test_3_concurrent_replay_from_8_threads_runs_once(self) -> None:
        started = threading.Barrier(8)
        frame = _frame()
        body = wire.seal_op(self.key, frame, audience="broker", now=BASE_NOW)
        results: list[tuple[int, bytes]] = []
        lock = threading.Lock()

        def worker() -> None:
            started.wait()
            res = _raw_post(self.server.address, "/frame", body)
            with lock:
                results.append(res)

        threads = [threading.Thread(target=worker) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10.0)

        self.assertEqual(len(self.engine.calls), 1)
        statuses = [s for s, _ in results]
        self.assertEqual(statuses.count(200), 1)
        self.assertEqual(statuses.count(403), 7)
        self.assertEqual(self.ledger.counts().get("replayed", 0), 7)

    def test_4_replay_after_restart_is_still_refused(self) -> None:
        frame = _frame()
        body = wire.seal_op(self.key, frame, audience="broker", now=BASE_NOW)
        status, _ = _raw_post(self.server.address, "/frame", body)
        self.assertEqual(status, 200)
        self.assertEqual(len(self.engine.calls), 1)

        self.server.stop()
        self.ledger.close()

        self.ledger = Ledger(self.ledger_path)
        restarted_engine = _FakeEngine()
        self.server = EngineServer(
            restarted_engine,
            audience="broker",
            trusted_keys=self.trusted,
            ledger=self.ledger,
            describe=lambda: self.description,
            bind=("127.0.0.1", 0),
            clock=self.clock,
        )
        self.server.start()

        status, resp_body = _raw_post(self.server.address, "/frame", body)
        self.assertEqual(status, 403)
        self.assertEqual(resp_body, b'{"ok":false,"error":"denied"}')
        self.assertEqual(len(restarted_engine.calls), 0)
        self.assertEqual(self.ledger.counts().get("replayed", 0), 1)

    def test_5_wrong_audience_and_wrong_key_give_broker_fault(self) -> None:
        # Wrong audience: server refuses with 403, link maps 403 to broker_fault (not denied).
        relay_link = SignedHttpLink(
            self.url,
            self.key,
            audience="relay",
            allow_plain_http=True,
            clock=self.clock,
        )
        reply = relay_link.call(_frame())
        self.assertEqual(reply, BrokerReply.unavailable(reason="broker_fault"))
        self.assertEqual(len(self.engine.calls), 0)
        self.assertEqual(self.ledger.counts().get("wrong_audience", 0), 1)

        # Server trusts key A, link signs with key B -> broker_fault, not denied.
        other_key = PrivateKey.generate()
        other_link = SignedHttpLink(
            self.url,
            other_key,
            audience="broker",
            allow_plain_http=True,
            clock=self.clock,
        )
        reply_b = other_link.call(_frame())
        self.assertEqual(reply_b, BrokerReply.unavailable(reason="broker_fault"))
        self.assertEqual(other_link.control("relist", "alice", {}), BrokerReply.unavailable(reason="broker_fault"))
        with self.assertRaises(LinkError):
            other_link.describe()
        self.assertEqual(len(self.engine.calls), 0)
        self.assertEqual(self.ledger.counts().get("unknown_key", 0), 3)

    def test_6_engine_exception_and_bad_return_give_broker_fault(self) -> None:
        marker = "boom-detail-" + os.urandom(6).hex()

        def exploding(_frame: AdmittedFrame) -> BrokerReply:
            raise RuntimeError(marker)

        self.server.stop()
        self.engine = _FakeEngine(handler=exploding)
        self.server = EngineServer(
            self.engine,
            audience="broker",
            trusted_keys=self.trusted,
            ledger=self.ledger,
            describe=lambda: self.description,
            bind=("127.0.0.1", 0),
            clock=self.clock,
        )
        self.server.start()
        host, port = self.server.address
        link = SignedHttpLink(
            f"http://{host}:{port}",
            self.key,
            audience="broker",
            allow_plain_http=True,
            clock=self.clock,
        )

        reply = link.call(_frame())
        self.assertEqual(reply, BrokerReply.unavailable(reason="broker_fault"))
        self.assertNotIn(marker, str(reply))
        self.assertNotIn(marker, json.dumps(reply_to_wire(reply)))

        # Non-BrokerReply return also becomes broker_fault.
        self.server.stop()
        bad_return_engine = _FakeEngine(handler=lambda _f: {"ok": True, "result": {}})
        self.server = EngineServer(
            bad_return_engine,
            audience="broker",
            trusted_keys=self.trusted,
            ledger=self.ledger,
            describe=lambda: self.description,
            bind=("127.0.0.1", 0),
            clock=self.clock,
        )
        self.server.start()
        host, port = self.server.address
        link = SignedHttpLink(
            f"http://{host}:{port}",
            self.key,
            audience="broker",
            allow_plain_http=True,
            clock=self.clock,
        )
        self.assertEqual(link.call(_frame()), BrokerReply.unavailable(reason="broker_fault"))

        # An engine attempting an unsafe BrokerReply message fails closed to broker_fault.
        self.server.stop()
        unsafe_msg_engine = _FakeEngine(handler=lambda _f: BrokerReply.unavailable(marker))
        self.server = EngineServer(
            unsafe_msg_engine,
            audience="broker",
            trusted_keys=self.trusted,
            ledger=self.ledger,
            describe=lambda: self.description,
            bind=("127.0.0.1", 0),
            clock=self.clock,
        )
        self.server.start()
        host, port = self.server.address
        link = SignedHttpLink(
            f"http://{host}:{port}",
            self.key,
            audience="broker",
            allow_plain_http=True,
            clock=self.clock,
        )
        reply = link.call(_frame())
        self.assertEqual(reply, BrokerReply.unavailable(reason="broker_fault"))
        self.assertNotIn(marker, str(reply))

    def test_7_oversized_reply_gives_reply_too_large(self) -> None:
        self.server.stop()
        big_engine = _FakeEngine(
            handler=lambda _f: BrokerReply(ok=True, result={"data": "x" * 2048})
        )
        self.server = EngineServer(
            big_engine,
            audience="broker",
            trusted_keys=self.trusted,
            ledger=self.ledger,
            describe=lambda: self.description,
            bind=("127.0.0.1", 0),
            clock=self.clock,
            max_reply_bytes=256,
        )
        self.server.start()
        host, port = self.server.address
        link = SignedHttpLink(
            f"http://{host}:{port}",
            self.key,
            audience="broker",
            allow_plain_http=True,
            clock=self.clock,
        )

        reply = link.call(_frame())
        self.assertFalse(reply.ok)
        self.assertEqual(reply.error, "unavailable")
        self.assertEqual(reply.reason, "reply_too_large")
        self.assertEqual(reply.message, "Reply too large")

    def test_8_describe_and_describe_full_and_replay_refused(self) -> None:
        self.assertEqual(self.link.describe(), self.description)
        full = self.link.describe_full()
        self.assertEqual(full, {"result": self.description, "ledger": {"refusals": {}}})

        # Trigger one refusal and verify describe_full returns counts only.
        other_key = PrivateKey.generate()
        bad_body = wire.seal_op(other_key, _frame(), audience="broker", now=BASE_NOW)
        status, _ = _raw_post(self.server.address, "/frame", bad_body)
        self.assertEqual(status, 403)

        full_after = self.link.describe_full()
        self.assertEqual(
            full_after,
            {"result": self.description, "ledger": {"refusals": {"unknown_key": 1}}},
        )
        self.assertEqual(set(full_after["ledger"]), {"refusals"})

        # Replay of a signed describe body is refused.
        describe_body = wire.seal_describe(self.key, audience="broker", now=BASE_NOW, nonce=_ref())
        s1, b1 = _raw_post(self.server.address, "/frame", describe_body)
        self.assertEqual(s1, 200)
        parsed = json.loads(b1)
        self.assertEqual(parsed["ok"], True)
        self.assertEqual(parsed["result"], self.description)
        self.assertEqual(parsed["ledger"], {"refusals": {"unknown_key": 1}})

        s2, b2 = _raw_post(self.server.address, "/frame", describe_body)
        self.assertEqual(s2, 403)
        self.assertEqual(b2, b'{"ok":false,"error":"denied"}')
        self.assertEqual(self.ledger.counts().get("replayed", 0), 1)

        # Failing describe callback is masked as LinkError without leaking exception text.
        marker = "describe-err-" + os.urandom(6).hex()

        def bad_describe() -> dict[str, Any]:
            raise RuntimeError(marker)

        self.server.stop()
        self.server = EngineServer(
            self.engine,
            audience="broker",
            trusted_keys=self.trusted,
            ledger=self.ledger,
            describe=bad_describe,
            bind=("127.0.0.1", 0),
            clock=self.clock,
        )
        self.server.start()
        host, port = self.server.address
        link = SignedHttpLink(
            f"http://{host}:{port}",
            self.key,
            audience="broker",
            allow_plain_http=True,
            clock=self.clock,
        )
        with self.assertRaises(LinkError) as ctx:
            link.describe()
        self.assertNotIn(marker, str(ctx.exception))

    def test_9_control_frames(self) -> None:
        # When server has control=None, a valid signed control frame gets denied (via 200).
        denied = self.link.control("relist", "alice", {"name": "linear"})
        self.assertEqual(denied, BrokerReply.denied())
        self.assertEqual(self.ledger.recent(1)[0]["operation"], "control:relist")
        self.assertEqual(self.ledger.recent(1)[0]["principal"], "alice")
        self.assertEqual(self.ledger.recent(1)[0]["outcome"], "denied")

        # Server with a control callback.
        seen: list[tuple[str, str | None, dict[str, Any]]] = []
        param_marker = "ctrl-param-" + os.urandom(6).hex()

        def handle_control(
            action: str, person: str | None, params: dict[str, Any]
        ) -> BrokerReply:
            seen.append((action, person, params))
            if action == "disconnect":
                raise RuntimeError("secret-crash-" + param_marker)
            if action == "approve_change":
                return "not a reply"  # type: ignore[return-value]
            if action == "client_metadata":
                return BrokerReply(ok=True, result={"blob": "z" * 2048})
            return BrokerReply(ok=True, result={"action": action, "who": person or "-"})

        self.server.stop()
        self.server = EngineServer(
            self.engine,
            audience="relay",
            trusted_keys=self.trusted,
            ledger=self.ledger,
            describe=lambda: self.description,
            control=handle_control,
            bind=("127.0.0.1", 0),
            clock=self.clock,
            max_reply_bytes=256,
        )
        self.server.start()
        host, port = self.server.address
        relay_link = SignedHttpLink(
            f"http://{host}:{port}",
            self.key,
            audience="relay",
            allow_plain_http=True,
            clock=self.clock,
        )

        # Normal control with person and with person=None.
        r1 = relay_link.control("begin_connect", "alice", {"target": param_marker})
        self.assertEqual(r1, BrokerReply(ok=True, result={"action": "begin_connect", "who": "alice"}))
        rec1 = self.ledger.recent(1)[0]
        self.assertEqual(rec1["operation"], "control:begin_connect")
        self.assertEqual(rec1["principal"], "alice")
        self.assertEqual(rec1["outcome"], "ok")
        self.assertNotIn(param_marker, json.dumps(rec1))

        r2 = relay_link.control("relist", None, {})
        self.assertEqual(r2, BrokerReply(ok=True, result={"action": "relist", "who": "-"}))
        rec2 = self.ledger.recent(1)[0]
        self.assertEqual(rec2["operation"], "control:relist")
        self.assertEqual(rec2["principal"], "-")
        self.assertEqual(rec2["outcome"], "ok")

        # Exception in control -> broker_fault without leaking text.
        r3 = relay_link.control("disconnect", "alice", {})
        self.assertEqual(r3, BrokerReply.unavailable(reason="broker_fault"))
        self.assertNotIn(param_marker, str(r3))
        self.assertEqual(self.ledger.recent(1)[0]["outcome"], "unavailable")

        # Non-BrokerReply return -> broker_fault.
        r4 = relay_link.control("approve_change", "alice", {})
        self.assertEqual(r4, BrokerReply.unavailable(reason="broker_fault"))

        # Oversized control reply -> reply_too_large.
        r5 = relay_link.control("client_metadata", None, {})
        self.assertEqual(
            r5, BrokerReply.unavailable(message="Reply too large", reason="reply_too_large")
        )

        # Bad action or bad person never raises from link.control.
        self.assertEqual(
            relay_link.control("not_an_action", "alice", {}),
            BrokerReply.unavailable(reason="broker_fault"),
        )
        self.assertEqual(
            relay_link.control("relist", "Bad Person", {}),
            BrokerReply.unavailable(reason="broker_fault"),
        )

        # Replaying a signed control frame is refused.
        ctrl_body = wire.seal_control(
            self.key,
            audience="relay",
            now=BASE_NOW,
            nonce=_ref(),
            action="finish_connect",
            person="alice",
            params={"code": "ok"},
        )
        s1, _ = _raw_post(self.server.address, "/frame", ctrl_body)
        self.assertEqual(s1, 200)
        count_before = len(seen)
        s2, b2 = _raw_post(self.server.address, "/frame", ctrl_body)
        self.assertEqual(s2, 403)
        self.assertEqual(b2, b'{"ok":false,"error":"denied"}')
        self.assertEqual(len(seen), count_before)

    def test_10_link_never_raises_on_network_or_protocol_faults(self) -> None:
        # 1. Server down.
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.bind(("127.0.0.1", 0))
        closed_port = sock.getsockname()[1]
        sock.close()
        down_link = SignedHttpLink(
            f"http://127.0.0.1:{closed_port}",
            self.key,
            audience="broker",
            timeout_s=1.0,
            allow_plain_http=True,
            clock=self.clock,
        )
        self.assertEqual(down_link.call(_frame()), BrokerReply.unavailable(reason="broker_fault"))
        self.assertEqual(
            down_link.control("relist", None, {}), BrokerReply.unavailable(reason="broker_fault")
        )
        with self.assertRaises(LinkError):
            down_link.describe()

        # 2. Server that answers garbage.
        class _GarbageHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return

            def do_POST(self) -> None:
                n = int(self.headers.get("Content-Length", "0"))
                if n:
                    self.rfile.read(n)
                self.send_response(200)
                self.send_header("Content-Length", "11")
                self.end_headers()
                self.wfile.write(b"not-json!!!")

        with _StubServer(_GarbageHandler) as stub:
            link = SignedHttpLink(
                stub.url, self.key, audience="broker", timeout_s=2.0, allow_plain_http=True, clock=self.clock
            )
            self.assertEqual(link.call(_frame()), BrokerReply.unavailable(reason="broker_fault"))
            with self.assertRaises(LinkError):
                link.describe()

        # 3. Server that redirects (must never follow redirects).
        redirect_target_hits = 0

        class _RedirectHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return

            def do_POST(self) -> None:
                nonlocal redirect_target_hits
                n = int(self.headers.get("Content-Length", "0"))
                if n:
                    self.rfile.read(n)
                if self.path == "/target":
                    redirect_target_hits += 1
                    body = b'{"ok":true,"result":{}}'
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_response(307)
                self.send_header("Location", "/target")
                self.send_header("Content-Length", "0")
                self.end_headers()

        with _StubServer(_RedirectHandler) as stub:
            link = SignedHttpLink(
                stub.url, self.key, audience="broker", timeout_s=2.0, allow_plain_http=True, clock=self.clock
            )
            self.assertEqual(link.call(_frame()), BrokerReply.unavailable(reason="broker_fault"))
            self.assertEqual(redirect_target_hits, 0)
            with self.assertRaises(LinkError):
                link.describe()
            self.assertEqual(redirect_target_hits, 0)

        # 4. Server that sleeps past timeout.
        release = threading.Event()

        class _SlowHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return

            def do_POST(self) -> None:
                n = int(self.headers.get("Content-Length", "0"))
                if n:
                    self.rfile.read(n)
                release.wait(timeout=2.0)

        with _StubServer(_SlowHandler) as stub:
            link = SignedHttpLink(
                stub.url, self.key, audience="broker", timeout_s=0.15, allow_plain_http=True, clock=self.clock
            )
            t0 = time.monotonic()
            reply = link.call(_frame())
            elapsed = time.monotonic() - t0
            release.set()
            self.assertEqual(reply, BrokerReply.unavailable(reason="broker_fault"))
            self.assertLess(elapsed, 1.5)

        # 5. Any 403 (even with {"ok":false,"error":"denied"}) becomes broker_fault.
        class _Denied403Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return

            def do_POST(self) -> None:
                n = int(self.headers.get("Content-Length", "0"))
                if n:
                    self.rfile.read(n)
                body = b'{"ok":false,"error":"denied"}'
                self.send_response(403)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        with _StubServer(_Denied403Handler) as stub:
            link = SignedHttpLink(
                stub.url, self.key, audience="broker", timeout_s=2.0, allow_plain_http=True, clock=self.clock
            )
            self.assertEqual(link.call(_frame()), BrokerReply.unavailable(reason="broker_fault"))
            self.assertEqual(
                link.control("relist", None, {}), BrokerReply.unavailable(reason="broker_fault")
            )
            with self.assertRaises(LinkError):
                link.describe()

        # 6. Server returning oversized response becomes broker_fault.
        class _HugeHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return

            def do_POST(self) -> None:
                n = int(self.headers.get("Content-Length", "0"))
                if n:
                    self.rfile.read(n)
                body = json.dumps({"ok": True, "result": {"v": "a" * 4096}}).encode("ascii")
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        with _StubServer(_HugeHandler) as stub:
            link = SignedHttpLink(
                stub.url,
                self.key,
                audience="broker",
                timeout_s=2.0,
                allow_plain_http=True,
                clock=self.clock,
                max_reply_bytes=256,
            )
            self.assertEqual(link.call(_frame()), BrokerReply.unavailable(reason="broker_fault"))

        # 7. Server returning unsafe unavailable message or bad describe ledger is rejected.
        class _UnsafeMsgHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return

            def do_POST(self) -> None:
                n = int(self.headers.get("Content-Length", "0"))
                if n:
                    self.rfile.read(n)
                body = b'{"ok":false,"error":"unavailable","message":"raw-trace-leak"}'
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        with _StubServer(_UnsafeMsgHandler) as stub:
            link = SignedHttpLink(
                stub.url, self.key, audience="broker", timeout_s=2.0, allow_plain_http=True, clock=self.clock
            )
            self.assertEqual(link.call(_frame()), BrokerReply.unavailable(reason="broker_fault"))

        class _LeakyDescribeHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return

            def do_POST(self) -> None:
                n = int(self.headers.get("Content-Length", "0"))
                if n:
                    self.rfile.read(n)
                body = b'{"ok":true,"result":{},"ledger":{"refusals":{"unsigned":1},"rows":[]}}'
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        with _StubServer(_LeakyDescribeHandler) as stub:
            link = SignedHttpLink(
                stub.url, self.key, audience="broker", timeout_s=2.0, allow_plain_http=True, clock=self.clock
            )
            with self.assertRaises(LinkError):
                link.describe_full()

    def test_11_constructors_refuse_unsafe_values(self) -> None:
        other = PrivateKey.generate()

        # EngineServer rejections.
        with self.assertRaises(ValueError):
            EngineServer(
                self.engine, audience="broker", trusted_keys={}, ledger=self.ledger, describe=lambda: {}
            )
        with self.assertRaises(ValueError):
            EngineServer(
                self.engine,
                audience="broker",
                trusted_keys={self.kid: other.public_bytes()},
                ledger=self.ledger,
                describe=lambda: {},
            )
        with self.assertRaises(ValueError):
            EngineServer(
                self.engine,
                audience="unknown",
                trusted_keys=self.trusted,
                ledger=self.ledger,
                describe=lambda: {},
            )
        with self.assertRaises(ValueError):
            EngineServer(
                self.engine,
                audience="broker",
                trusted_keys=self.trusted,
                ledger=self.ledger,
                describe=lambda: {},
                bind=("0.0.0.0", 0),
            )
        with self.assertRaises(ValueError):
            EngineServer(
                self.engine,
                audience="broker",
                trusted_keys=self.trusted,
                ledger=self.ledger,
                describe=lambda: {},
                control="not-callable",  # type: ignore[arg-type]
            )
        with self.assertRaises(ValueError):
            EngineServer(
                self.engine,
                audience="broker",
                trusted_keys=self.trusted,
                ledger=self.ledger,
                describe=lambda: {},
                max_reply_bytes=0,
            )
        with self.assertRaises(ValueError):
            EngineServer(
                self.engine,
                audience="broker",
                trusted_keys=self.trusted,
                ledger=self.ledger,
                describe=lambda: {},
                max_reply_bytes=-10,
            )

        # Non-loopback bind is allowed only when explicitly opted in.
        opted_in = EngineServer(
            self.engine,
            audience="broker",
            trusted_keys=self.trusted,
            ledger=self.ledger,
            describe=lambda: {},
            bind=("0.0.0.0", 0),
            allow_non_loopback=True,
        )
        self.assertIsNotNone(opted_in)

        # SignedHttpLink rejections.
        with self.assertRaises(ValueError):
            SignedHttpLink("http://127.0.0.1:8080", self.key, audience="broker")
        userinfo_url = f"https://alice:{os.urandom(4).hex()}@broker.example"
        with self.assertRaises(ValueError):
            SignedHttpLink(userinfo_url, self.key, audience="broker")
        with self.assertRaises(ValueError):
            SignedHttpLink("https://alice@broker.example", self.key, audience="broker")
        with self.assertRaises(ValueError):
            SignedHttpLink("https://broker.example?x=1", self.key, audience="broker")
        with self.assertRaises(ValueError):
            SignedHttpLink("https://broker.example?", self.key, audience="broker")
        with self.assertRaises(ValueError):
            SignedHttpLink("https://broker.example#frag", self.key, audience="broker")
        with self.assertRaises(ValueError):
            SignedHttpLink("https://broker.example#", self.key, audience="broker")
        with self.assertRaises(ValueError):
            SignedHttpLink("file:///etc/passwd", self.key, audience="broker", allow_plain_http=True)
        for bad_timeout in (0, -1, -0.1, float("nan"), float("inf"), True):
            with self.assertRaises(ValueError):
                SignedHttpLink(
                    "https://broker.example", self.key, audience="broker", timeout_s=bad_timeout
                )
        with self.assertRaises(ValueError):
            SignedHttpLink("https://broker.example", self.key, audience="other")

        link = SignedHttpLink("https://broker.example", self.key, audience="broker")
        self.assertNotIn(self.key.seed().hex(), repr(link))
        assert link._ssl_context is not None
        self.assertEqual(link._ssl_context.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(link._ssl_context.check_hostname)

        ipv6_link = SignedHttpLink("https://[::1]:8443", self.key, audience="broker")
        self.assertIn("https://[::1]:8443/frame", repr(ipv6_link))

    def test_12_no_argument_value_in_server_stdout_or_stderr(self) -> None:
        marker = "arg-marker-" + os.urandom(8).hex()
        out_buf = io.StringIO()
        err_buf = io.StringIO()

        with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
            frame = _frame(arguments={"repo": marker})
            reply = self.link.call(frame)
            self.assertTrue(reply.ok)

            # Control frame with marker in params.
            self.link.control("begin_connect", "alice", {"target": marker})

            # Tampered args_mismatch containing marker.
            good_body = wire.seal_op(
                self.key, _frame(arguments={"repo": "a"}), audience="broker", now=BASE_NOW
            )
            outer = json.loads(good_body)
            _raw_post(
                self.server.address,
                "/frame",
                json.dumps({**outer, "args": wire.b64u(json.dumps({"repo": marker}).encode())}).encode(),
            )

            # Unsigned frame containing marker.
            unsigned = dict(outer)
            del unsigned["sig"]
            unsigned["args"] = wire.b64u(json.dumps({"repo": marker}).encode())
            _raw_post(self.server.address, "/frame", json.dumps(unsigned).encode())

            # Unknown route containing marker.
            _raw_request(self.server.address, "GET", f"/{marker}")

            # Healthz check.
            status, health_body = _raw_request(self.server.address, "GET", "/healthz")
            self.assertEqual(status, 200)
            self.assertEqual(health_body, b'{"ok":true}')

        captured = out_buf.getvalue() + err_buf.getvalue()
        self.assertNotIn(marker, captured)
        self.assertNotIn(marker, json.dumps(self.ledger.recent(100)))

    def test_routes_and_content_length_checks(self) -> None:
        status, body = _raw_request(self.server.address, "GET", "/healthz")
        self.assertEqual(status, 200)
        self.assertEqual(body, b'{"ok":true}')

        for method, path in (
            ("GET", "/"),
            ("GET", "/frame"),
            ("POST", "/healthz"),
            ("POST", "/other"),
            ("PUT", "/frame"),
            ("DELETE", "/frame"),
        ):
            status, body = _raw_request(self.server.address, method, path)
            self.assertEqual(status, 404, (method, path))
            self.assertEqual(body, b"", (method, path))

        bad_requests = (
            b"POST /frame HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
            b"POST /frame HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: nope\r\nConnection: close\r\n\r\n",
            f"POST /frame HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {wire.MAX_FRAME_BYTES + 1}\r\nConnection: close\r\n\r\n".encode(
                "ascii"
            ),
            b"POST /frame HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
            b"POST /frame HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n",
        )
        for raw_req in bad_requests:
            sock = socket.create_connection(self.server.address, timeout=5.0)
            try:
                sock.sendall(raw_req)
                resp = b""
                while True:
                    chunk = sock.recv(4096)
                    if not chunk:
                        break
                    resp += chunk
            finally:
                sock.close()
            self.assertIn(b" 403 ", resp.splitlines()[0])
            self.assertTrue(resp.endswith(b'{"ok":false,"error":"denied"}'))
        self.assertEqual(len(self.engine.calls), 0)

    def test_ledger_unavailable_refuses_to_run_engine_or_control(self) -> None:
        broken_engine = _FakeEngine()
        control_calls: list[str] = []
        with EngineServer(
            broken_engine,
            audience="broker",
            trusted_keys=self.trusted,
            ledger=_BrokenLedger(),  # type: ignore[arg-type]
            describe=lambda: self.description,
            control=lambda action, _p, _params: (
                control_calls.append(action) or BrokerReply(ok=True, result={})
            ),
            bind=("127.0.0.1", 0),
            clock=self.clock,
        ) as srv:
            host, port = srv.address
            link = SignedHttpLink(
                f"http://{host}:{port}",
                self.key,
                audience="broker",
                allow_plain_http=True,
                clock=self.clock,
            )
            self.assertEqual(link.call(_frame()), BrokerReply.unavailable(reason="broker_fault"))
            self.assertEqual(
                link.control("relist", "alice", {}), BrokerReply.unavailable(reason="broker_fault")
            )
            with self.assertRaises(LinkError):
                link.describe()
            self.assertEqual(len(broken_engine.calls), 0)
            self.assertEqual(len(control_calls), 0)

    def test_no_port_shadowing_on_0_0_0_0_and_engine_slow_client_deadline(self) -> None:
        # 1. allow_reuse_address is False: EngineServer on 0.0.0.0 refuses to shadow an
        #    already-listening 127.0.0.1 socket, and its own listening socket has SO_REUSEADDR=0.
        holder = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            holder.bind(("127.0.0.1", 0))
            holder.listen(5)
            held_port = holder.getsockname()[1]
            with self.assertRaises(OSError):
                with EngineServer(
                    self.engine,
                    audience="broker",
                    trusted_keys=self.trusted,
                    ledger=self.ledger,
                    describe=lambda: {},
                    bind=("0.0.0.0", held_port),
                    allow_non_loopback=True,
                ):
                    pass
        finally:
            holder.close()

        with EngineServer(
            self.engine,
            audience="broker",
            trusted_keys=self.trusted,
            ledger=self.ledger,
            describe=lambda: {},
            bind=("127.0.0.1", 0),
            request_timeout_s=0.25,
        ) as srv:
            assert srv._httpd is not None
            self.assertFalse(srv._httpd.allow_reuse_address)
            self.assertEqual(
                srv._httpd.socket.getsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR), 0
            )
            _, port = srv.address
            hijack = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            hijack.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                with self.assertRaises(OSError):
                    hijack.bind(("127.0.0.1", port))
            finally:
                hijack.close()

            # Slow client trickling body bytes 1 byte every 0.05s hits the 0.25s total deadline.
            s = socket.create_connection(("127.0.0.1", port), timeout=2.0)
            try:
                t0 = time.monotonic()
                s.sendall(
                    b"POST /frame HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 200\r\nConnection: close\r\n\r\n"
                )
                closed = False
                for _ in range(25):
                    time.sleep(0.05)
                    try:
                        s.sendall(b"a")
                    except OSError:
                        closed = True
                        break
                    s.settimeout(0.01)
                    try:
                        chunk = s.recv(256)
                        if chunk == b"" or b"403" in chunk:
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
                s.close()

    def test_long_principal_does_not_execute_without_receipt_or_crash_handler(self) -> None:
        long_p = "p" * 140
        frame = _frame(principal=long_p, grant=_grant(principal=long_p))
        reply = self.link.call(frame)
        self.assertEqual(len(self.engine.calls), 0)
        self.assertEqual(reply, BrokerReply.unavailable(reason="broker_fault"))
        self.assertEqual(self.ledger.counts().get("malformed", 0), 1)

        # Even if a custom ledger raises ValueError from record(), handler does not crash.
        class _ValueErrLedger:
            def claim(self, ref: str, exp: int, now: int) -> bool:
                return True

            def refuse(self, reason: str, *, kid: str | None, now: int) -> None:
                return

            def record(
                self, ref: str, principal: str, operation: str, outcome: str, *, now: int
            ) -> None:
                raise ValueError("field rejected")

            def counts(self) -> dict[str, int]:
                return {}

        with EngineServer(
            _FakeEngine(),
            audience="broker",
            trusted_keys=self.trusted,
            ledger=_ValueErrLedger(),  # type: ignore[arg-type]
            describe=lambda: {},
            bind=("127.0.0.1", 0),
            clock=self.clock,
        ) as srv:
            host, port = srv.address
            link = SignedHttpLink(
                f"http://{host}:{port}",
                self.key,
                audience="broker",
                allow_plain_http=True,
                clock=self.clock,
            )
            self.assertEqual(link.call(_frame()), BrokerReply.unavailable(reason="broker_fault"))


if __name__ == "__main__":
    unittest.main()
