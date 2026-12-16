"""Tests for the broker's intake API (`licit/intake.py`)."""

from __future__ import annotations

import http.client
import json
import tempfile
import unittest
from pathlib import Path
from typing import Any

from licit.connections import ConnectionRegistry
from licit.intake import DEFAULT_MAIL_FROM, RESEND_URL, Intake, IntakeServer
from licit.safe_file import FileSafe, FileSafeWriter, init_key_file, plant_canary

TOKEN = "fake-intake-token-0123456789"
FAKE_KEY = "ghp_FAKEFAKEFAKE_not_a_real_key"
FAKE_MAIL_KEY = "re_FAKE_mail_key_not_real"


class FakeMail:
    def __init__(self, status: int = 200) -> None:
        self.status = status
        self.sent: list[tuple[str, dict[str, str], dict[str, Any]]] = []

    def __call__(self, url: str, headers: dict[str, str], body: bytes) -> int:
        self.sent.append((url, dict(headers), json.loads(body)))
        return self.status


class IntakeTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        root = Path(self._tmp.name)
        self.key_file = root / "keys" / "broker.key"
        self.key_file.parent.mkdir()
        init_key_file(self.key_file)
        self.safe_root = root / "broker" / "safe"
        self.writer = FileSafeWriter(self.safe_root, self.key_file)
        plant_canary(self.writer)
        self.safe = FileSafe(self.safe_root, self.key_file)
        self.registry = ConnectionRegistry(root / "broker" / "connections.json")
        self.mail = FakeMail()
        self.intake = Intake(
            registry=self.registry, safe=self.safe, writer=self.writer, token=TOKEN,
            mail_transport=self.mail,
        )
        self.server = IntakeServer(self.intake, bind=("127.0.0.1", 0))
        self.server.start()

    def tearDown(self) -> None:
        self.server.stop()
        self._tmp.cleanup()

    def req(self, method: str, path: str, body: Any = None, token: str | None = TOKEN) -> tuple[int, dict[str, Any], bytes]:
        host, port = self.server.address
        conn = http.client.HTTPConnection(host, port, timeout=5)
        headers = {"Content-Type": "application/json"}
        if token is not None:
            headers["x-licit-intake"] = token
        data = None if body is None else json.dumps(body).encode()
        conn.request(method, path, body=data, headers=headers)
        resp = conn.getresponse()
        raw = resp.read()
        conn.close()
        return resp.status, (json.loads(raw) if raw else {}), raw

    def test_token_required(self) -> None:
        for tok in (None, "", "wrong-token-wrong-token-x", TOKEN + "x"):
            status, _, _ = self.req("GET", "/slots", token=tok)
            self.assertEqual(status, 403)
        status, body, _ = self.req("GET", "/slots")
        self.assertEqual(status, 200)
        self.assertEqual(body, {"slots": []})  # canary hidden

    def test_add_put_list_remove(self) -> None:
        s, b, _ = self.req("POST", "/connections", {"name": "gh", "connector": "github", "owner": None, "scope": "shared"})
        self.assertEqual((s, b), (200, {"ok": True}))
        s, b, _ = self.req("POST", "/connections", {"name": "gh", "connector": "github", "owner": None, "scope": "shared"})
        self.assertEqual(s, 409)
        conn = self.registry.get("gh")
        assert conn is not None
        self.assertEqual((conn.slot, conn.owner), ("gh", None))
        s, b, _ = self.req("GET", "/slots")
        self.assertEqual(b, {"slots": [{"name": "gh", "set": False}]})

        s, b, raw = self.req("PUT", "/slots/gh", {"value": FAKE_KEY, "owner": None})
        self.assertEqual((s, b), (200, {"ok": True}))
        self.assertNotIn(FAKE_KEY.encode(), raw)
        self.assertEqual(self.safe.read("gh"), FAKE_KEY)
        s, b, raw = self.req("GET", "/slots")
        self.assertEqual(b, {"slots": [{"name": "gh", "set": True}]})
        self.assertNotIn(FAKE_KEY.encode(), raw)

        s, b, _ = self.req("DELETE", "/connections/gh")
        self.assertEqual((s, b), (200, {"ok": True}))
        self.assertIsNone(self.registry.get("gh"))
        self.assertFalse(self.safe.describe("gh").is_set)
        s, _, _ = self.req("DELETE", "/connections/gh")
        self.assertEqual(s, 404)

    def test_private_connection_owner(self) -> None:
        s, _, _ = self.req("POST", "/connections", {"name": "mine", "connector": "linear", "owner": None, "scope": "private"})
        self.assertEqual(s, 400)
        s, _, _ = self.req("POST", "/connections", {"name": "mine", "connector": "linear", "owner": "alice", "scope": "private"})
        self.assertEqual(s, 200)
        s, b, _ = self.req("PUT", "/slots/mine", {"value": FAKE_KEY, "owner": "bob"})
        self.assertEqual((s, b["error"]), (409, "owner_mismatch"))
        s, _, _ = self.req("PUT", "/slots/mine", {"value": FAKE_KEY, "owner": "alice"})
        self.assertEqual(s, 200)
        self.assertEqual(self.safe.read("mine", owner="alice"), FAKE_KEY)

    def test_bad_input(self) -> None:
        bad = [
            {"name": "Bad_Name", "connector": "github", "owner": None, "scope": "shared"},
            {"name": "ok", "connector": "nosuch", "owner": None, "scope": "shared"},
            {"name": "ok", "connector": "github", "owner": None, "scope": "team"},
        ]
        for body in bad:
            s, _, _ = self.req("POST", "/connections", body)
            self.assertEqual(s, 400)
        s, _, _ = self.req("PUT", "/slots/licit-canary", {"value": "x", "owner": None})
        self.assertEqual(s, 400)
        s, _, raw = self.req("PUT", "/slots/gh", {"value": "\nbad-" + FAKE_KEY, "owner": None})
        self.assertEqual(s, 400)
        self.assertNotIn(FAKE_KEY.encode(), raw)
        s, _, _ = self.req("GET", "/nothing")
        self.assertEqual(s, 404)

    def test_email_without_key(self) -> None:
        s, b, _ = self.req("POST", "/system/email", {"to": "a@example.com", "subject": "Hi", "text": "Join"})
        self.assertEqual((s, b), (200, {"sent": False, "reason": "no_mail_key"}))
        self.assertEqual(self.mail.sent, [])

    def test_email_with_key(self) -> None:
        self.req("PUT", "/slots/system-resend", {"value": FAKE_MAIL_KEY, "owner": None})
        s, b, raw = self.req("POST", "/system/email", {"to": "a@example.com", "subject": "Hi", "text": "Join"})
        self.assertEqual((s, b), (200, {"sent": True, "reason": None}))
        self.assertNotIn(FAKE_MAIL_KEY.encode(), raw)
        url, headers, payload = self.mail.sent[0]
        self.assertEqual(url, RESEND_URL)
        self.assertEqual(headers["Authorization"], f"Bearer {FAKE_MAIL_KEY}")
        self.assertEqual(payload, {"from": DEFAULT_MAIL_FROM, "to": ["a@example.com"], "subject": "Hi", "text": "Join"})

        self.req("PUT", "/slots/system-mail-from", {"value": "Team <team@example.com>", "owner": None})
        self.req("POST", "/system/email", {"to": "b@example.com", "subject": "Hi", "text": "Join"})
        self.assertEqual(self.mail.sent[1][2]["from"], "Team <team@example.com>")

        self.mail.status = 422
        s, b, _ = self.req("POST", "/system/email", {"to": "a@example.com", "subject": "Hi", "text": "Join"})
        self.assertEqual(b, {"sent": False, "reason": "send_failed"})

        s, _, _ = self.req("POST", "/system/email", {"to": "not-an-email", "subject": "Hi", "text": "Join"})
        self.assertEqual(s, 400)
        s, _, _ = self.req("POST", "/system/email", {"to": "a@example.com", "subject": "Hi\nBcc: x", "text": "Join"})
        self.assertEqual(s, 400)


if __name__ == "__main__":
    unittest.main()
