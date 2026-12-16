"""Tests for the shared connector contract. No network: urlopen is replaced."""

import io
import json
import os
import unittest
from unittest import mock

from connectors import base
from connectors.base import (
    Denied,
    HttpTransport,
    Invalid,
    Operation,
    Unavailable,
    check_arguments,
    clip,
    verify_hmac_sha256,
    verify_standard_webhook,
)

SECRET_ENV = "TFW_TEST_BASE_TOKEN"
MARKER = "synthetic-marker-not-a-real-token"


class FakeResponse(io.BytesIO):
    status = 200

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()


class HttpTransportTests(unittest.TestCase):
    def setUp(self):
        self.seen = []

        def fake_open(request, timeout):
            self.seen.append(request)
            return FakeResponse(json.dumps({"ok": True}).encode())

        patcher = mock.patch.object(base, "_open", fake_open)
        patcher.start()
        self.addCleanup(patcher.stop)
        os.environ.pop(SECRET_ENV, None)

    def test_rejects_plain_http(self):
        with self.assertRaises(ValueError):
            HttpTransport("http://api.example.com", SECRET_ENV)

    def test_missing_env_credential_is_unavailable_and_sends_nothing(self):
        transport = HttpTransport("https://api.example.com", SECRET_ENV)
        with self.assertRaises(Unavailable):
            transport.send("GET", "/x")
        self.assertEqual(self.seen, [])

    def test_env_credential_is_added_at_send_time(self):
        transport = HttpTransport("https://api.example.com", SECRET_ENV)
        with mock.patch.dict(os.environ, {SECRET_ENV: MARKER}):
            status, body = transport.send("GET", "/x")
        self.assertEqual((status, body), (200, {"ok": True}))
        self.assertEqual(self.seen[0].unredirected_hdrs["Authorization"], "Bearer " + MARKER)

    def test_broker_credential_source_wins_over_env(self):
        transport = HttpTransport(
            "https://api.example.com", SECRET_ENV, credential=lambda: MARKER + "-rotated"
        )
        with mock.patch.dict(os.environ, {SECRET_ENV: MARKER}):
            transport.send("GET", "/x")
        self.assertEqual(
            self.seen[0].unredirected_hdrs["Authorization"], "Bearer " + MARKER + "-rotated"
        )

    def test_credential_source_failure_sends_nothing(self):
        def lapsed():
            raise Unavailable()

        transport = HttpTransport("https://api.example.com", SECRET_ENV, credential=lapsed)
        with self.assertRaises(Unavailable):
            transport.send("GET", "/x")
        self.assertEqual(self.seen, [])

    def test_credential_must_be_callable(self):
        with self.assertRaises(TypeError):
            HttpTransport("https://api.example.com", SECRET_ENV, credential=MARKER)

    def test_repr_holds_no_token(self):
        transport = HttpTransport("https://api.example.com", SECRET_ENV, credential=lambda: MARKER)
        self.assertNotIn(MARKER, repr(transport))
        self.assertNotIn(MARKER, repr(vars(transport)))

    def test_paths_cannot_leave_the_fixed_host(self):
        transport = HttpTransport("https://api.example.com", SECRET_ENV, credential=lambda: MARKER)
        for path in ("https://evil.example/x", "x", "/a/../b"):
            with self.assertRaises(Invalid):
                transport.send("GET", path)
        self.assertEqual(self.seen, [])


class RedirectTests(unittest.TestCase):
    """Real opener, local server: a 302 must never carry the token anywhere."""

    def test_redirect_is_refused_and_token_never_forwarded(self):
        import http.server
        import threading

        hits = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                hits.append((self.path, self.headers.get("Authorization")))
                if self.path == "/start":
                    self.send_response(302)
                    self.send_header("Location", "/elsewhere")
                    self.end_headers()
                else:
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(b"{}")

            def log_message(self, *args):
                pass

        server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        transport = HttpTransport("https://api.example.com", SECRET_ENV, credential=lambda: MARKER)
        # Point the fixed base at the local plain-HTTP server for this test only.
        transport.base_url = f"http://127.0.0.1:{server.server_port}"
        with self.assertRaises(Unavailable):
            transport.send("GET", "/start")
        self.assertEqual([path for path, _ in hits], ["/start"])

    def test_oversized_and_nan_responses_are_unavailable(self):
        with self.assertRaises(Unavailable):
            base._read(io.BytesIO(b"x" * (base.MAX_RESPONSE + 1)))
        with self.assertRaises(Unavailable):
            base._json(b'{"p": NaN}')


class GrantTests(unittest.TestCase):
    def test_grant_types_are_strict(self):
        from connectors.base import Grant

        Grant("alex", "linear", "org", frozenset({"team-id"}))
        for bad in ("BLDX", {"BLD"}, frozenset({""}), frozenset({1})):
            with self.assertRaises(TypeError):
                Grant("alex", "linear", "org", bad)


class ContractTests(unittest.TestCase):
    OP = Operation(
        "demo_read",
        "Demo.",
        {
            "type": "object",
            "required": ["id"],
            "properties": {
                "id": {"type": "string", "pattern": "^[a-z]{3}$"},
                "limit": {"type": "integer", "minimum": 1, "maximum": 5},
            },
        },
    )

    def test_arguments_are_strict(self):
        check_arguments(self.OP, {"id": "abc", "limit": 5})
        for bad in ({}, {"id": "abcd"}, {"id": "abc", "x": 1}, {"id": "abc", "limit": True}):
            with self.assertRaises(Invalid):
                check_arguments(self.OP, bad)

    def test_hmac_needs_the_secret_and_a_match(self):
        body = b'{"a":1}'
        self.assertFalse(verify_hmac_sha256(SECRET_ENV, body, "00"))
        with mock.patch.dict(os.environ, {SECRET_ENV: "s"}):
            import hashlib
            import hmac

            good = hmac.new(b"s", body, hashlib.sha256).hexdigest()
            self.assertTrue(verify_hmac_sha256(SECRET_ENV, body, good))
            self.assertFalse(verify_hmac_sha256(SECRET_ENV, body + b" ", good))

    def test_hmac_never_raises_on_non_ascii_signature(self):
        with mock.patch.dict(os.environ, {SECRET_ENV: "s\n"}):
            self.assertFalse(verify_hmac_sha256(SECRET_ENV, b"x", "éé"))

    def test_standard_webhook_matches_and_rejects(self):
        import base64
        import hashlib
        import hmac

        key = b"k" * 24
        secret = "whsec_" + base64.b64encode(key).decode() + "\n"
        body = b'{"event_id":"evt_1"}'
        good = base64.b64encode(hmac.new(key, b"evt_1.100." + body, hashlib.sha256).digest())
        with mock.patch.dict(os.environ, {SECRET_ENV: secret}):
            ok = verify_standard_webhook(
                SECRET_ENV, "evt_1", "100", body, "v1,x v1," + good.decode()
            )
            self.assertTrue(ok)
            self.assertFalse(verify_standard_webhook(SECRET_ENV, "evt_2", "100", body, "v1,éé"))
            self.assertFalse(verify_standard_webhook(SECRET_ENV, "evt_1", "101", body, "v1,"))

    def test_standard_webhook_bad_secret_is_retryable(self):
        for value in ("", "whsec_***not-base64***"):
            with mock.patch.dict(os.environ, {SECRET_ENV: value}), self.assertRaises(Unavailable):
                verify_standard_webhook(SECRET_ENV, "e", "1", b"{}", "v1,x")

    def test_deeply_nested_json_is_unavailable(self):
        from connectors.base import _json

        with self.assertRaises(Unavailable):
            _json(b"[" * 200_000 + b"]" * 200_000)

    def test_clip_bounds_text(self):
        self.assertTrue(clip("x" * 30_000).endswith("[truncated]"))
        self.assertEqual(clip(None), "")

    def test_denied_is_distinct_from_unavailable(self):
        self.assertFalse(issubclass(Denied, Unavailable))


if __name__ == "__main__":
    unittest.main()
