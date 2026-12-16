"""Front-side signed HTTP link to an engine (broker or relay).

Inferred · Builder B1, 16 Dec 2026.

Signs every frame with `licit.wire` (`seal_op`, `seal_control`, `seal_describe`),
sends it to `POST /frame`, refuses redirects, enforces TLS unless
`allow_plain_http=True`, and treats every non-200 (including HTTP 403) as a
link fault.
"""

from __future__ import annotations

import http.client
import math
import secrets
import ssl
import time
import urllib.parse
from collections.abc import Callable
from typing import Any

from . import wire
from .ports import REPLY_ERRORS, REPLY_REASONS, AdmittedFrame, BrokerReply
from .signing import PrivateKey

DEFAULT_MAX_REPLY_BYTES = 1_500_000
_READ_CHUNK_BYTES = 65_536
_OK_KEYS = frozenset({"ok", "result"})
_DESCRIBE_REPLY_KEYS = frozenset({"ok", "result", "ledger"})
_LEDGER_KEYS = frozenset({"refusals"})
_SIMPLE_ERR_KEYS = frozenset({"ok", "error"})
_UNAVAILABLE_KEYS = frozenset({"ok", "error", "message", "reason"})


class LinkError(RuntimeError):
    """A link call such as `describe` failed. Never carries raw server text."""


class _OversizedReply(Exception):
    """Internal marker when a response body exceeds `max_reply_bytes`."""


def reply_to_wire(reply: BrokerReply) -> dict[str, Any]:
    """Turn a `BrokerReply` into its strict wire dict."""
    if not isinstance(reply, BrokerReply):
        raise TypeError("reply must be a BrokerReply")
    if reply.ok:
        assert reply.result is not None
        return {"ok": True, "result": reply.result}
    out: dict[str, Any] = {"ok": False, "error": reply.error}
    if reply.message is not None:
        out["message"] = reply.message
    if reply.reason is not None:
        out["reason"] = reply.reason
    return out


def reply_from_wire(obj: Any) -> BrokerReply:
    """Parse a strict wire dict into a `BrokerReply`. Raises `ValueError` on bad shapes."""
    if not isinstance(obj, dict) or "ok" not in obj:
        raise ValueError("reply must be a dict with 'ok'")
    ok = obj["ok"]
    if type(ok) is not bool:
        raise ValueError("'ok' must be a bool")

    if ok:
        if set(obj) != _OK_KEYS or not isinstance(obj["result"], dict):
            raise ValueError("an ok reply must contain only 'ok' and a dict 'result'")
        return BrokerReply(ok=True, result=obj["result"])

    error = obj.get("error")
    if not isinstance(error, str) or error not in REPLY_ERRORS:
        raise ValueError("unknown or missing reply error")

    if error in ("denied", "invalid"):
        if set(obj) != _SIMPLE_ERR_KEYS:
            raise ValueError("denied and invalid replies may contain only 'ok' and 'error'")
        return BrokerReply(ok=False, error=error)

    if not set(obj).issubset(_UNAVAILABLE_KEYS):
        raise ValueError("unknown keys in unavailable reply")
    message = obj.get("message")
    if "message" in obj and (not isinstance(message, str) or not message):
        raise ValueError("unavailable message must be a non-empty string")
    reason = obj.get("reason")
    if "reason" in obj and (not isinstance(reason, str) or reason not in REPLY_REASONS):
        raise ValueError("unknown unavailable reason")
    # BrokerReply enforces SAFE_UNAVAILABLE_MESSAGES on `message`.
    return BrokerReply(ok=False, error="unavailable", message=message, reason=reason)


def _parse_describe_reply(obj: Any) -> dict[str, Any]:
    """Validate `{"ok": true, "result": {...}, "ledger": {"refusals": {...}}}`."""
    if not isinstance(obj, dict) or set(obj) != _DESCRIBE_REPLY_KEYS:
        raise ValueError("bad describe reply shape")
    if type(obj["ok"]) is not bool or obj["ok"] is not True:
        raise ValueError("describe reply not ok")
    result = obj["result"]
    if not isinstance(result, dict):
        raise ValueError("describe result must be a dict")
    ledger = obj["ledger"]
    if not isinstance(ledger, dict) or set(ledger) != _LEDGER_KEYS:
        raise ValueError("describe ledger must contain only 'refusals'")
    raw_refusals = ledger["refusals"]
    if not isinstance(raw_refusals, dict):
        raise ValueError("describe refusals must be a dict")
    refusals: dict[str, int] = {}
    for reason, count in raw_refusals.items():
        if (
            not isinstance(reason, str)
            or reason not in wire.REFUSALS
            or type(count) is not int
            or count < 0
        ):
            raise ValueError("bad refusal count entry")
        refusals[reason] = count
    return {"result": result, "ledger": {"refusals": refusals}}


def _parse_engine_url(url: Any, *, allow_plain_http: bool) -> tuple[str, str, int | None, str]:
    if not isinstance(url, str) or not url:
        raise ValueError("url must be a non-empty string")
    if any(ord(ch) <= 32 or ord(ch) == 127 for ch in url) or "\\" in url:
        raise ValueError("url must not contain whitespace, control characters or backslashes")
    if "?" in url or "#" in url:
        raise ValueError("url must not contain a query or fragment")

    parsed = urllib.parse.urlsplit(url)
    scheme = parsed.scheme.lower()
    if scheme == "https":
        pass
    elif scheme == "http" and allow_plain_http:
        pass
    else:
        raise ValueError("url must use https:// (or pass allow_plain_http=True for http://)")

    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ValueError("url must not contain userinfo")
    if parsed.query or parsed.fragment:
        raise ValueError("url must not contain a query or fragment")

    host = parsed.hostname
    if not host:
        raise ValueError("url must include a host")
    port = parsed.port  # raises ValueError on invalid port

    base_path = (parsed.path or "").rstrip("/")
    if base_path.endswith("/frame"):
        frame_path = base_path
    else:
        frame_path = f"{base_path}/frame"
    return scheme, host, port, frame_path


class SignedHttpLink:
    """Front-side `BrokerLink` that sends signed frames over HTTP(S) to an engine."""

    def __init__(
        self,
        url: str,
        key: PrivateKey,
        *,
        audience: str,
        timeout_s: float = 25.0,
        allow_plain_http: bool = False,
        clock: Callable[[], float] = time.time,
        max_reply_bytes: int = DEFAULT_MAX_REPLY_BYTES,
    ) -> None:
        if type(allow_plain_http) is not bool:
            raise ValueError("allow_plain_http must be a bool")
        if not isinstance(key, PrivateKey):
            raise ValueError("key must be a PrivateKey")
        if audience not in wire.AUDIENCES:
            raise ValueError(f"unknown audience: {audience!r}")
        if (
            type(timeout_s) is bool
            or not isinstance(timeout_s, (int, float))
            or not math.isfinite(timeout_s)
            or timeout_s <= 0
        ):
            raise ValueError("timeout_s must be a positive finite number")
        if not callable(clock):
            raise ValueError("clock must be callable")
        if type(max_reply_bytes) is not int or max_reply_bytes <= 0:
            raise ValueError("max_reply_bytes must be a positive integer")

        scheme, host, port, frame_path = _parse_engine_url(
            url, allow_plain_http=allow_plain_http
        )
        self._scheme = scheme
        self._host = host
        self._port = port
        self._path = frame_path
        self._signer = key
        self._audience = audience
        self._timeout_s = float(timeout_s)
        self._clock = clock
        self._max_reply_bytes = max_reply_bytes
        self._ssl_context = ssl.create_default_context() if scheme == "https" else None

    def __repr__(self) -> str:
        host_part = f"[{self._host}]" if ":" in self._host else self._host
        port_part = f":{self._port}" if self._port is not None else ""
        return f"SignedHttpLink(url='{self._scheme}://{host_part}{port_part}{self._path}', audience={self._audience!r})"

    def _post(self, body: bytes) -> tuple[int, bytes]:
        deadline = time.monotonic() + self._timeout_s
        if self._scheme == "https":
            conn: http.client.HTTPConnection = http.client.HTTPSConnection(
                self._host,
                self._port,
                timeout=self._timeout_s,
                context=self._ssl_context,
            )
        else:
            conn = http.client.HTTPConnection(
                self._host,
                self._port,
                timeout=self._timeout_s,
            )

        headers = {
            "Content-Type": "application/json",
            "Content-Length": str(len(body)),
            "Accept": "application/json",
            "Connection": "close",
        }
        try:
            conn.request("POST", self._path, body=body, headers=headers)
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("timed out")
            if conn.sock is not None:
                conn.sock.settimeout(remaining)
            resp = conn.getresponse()
            status = resp.status
            # Refuse redirects immediately without reading further.
            if 300 <= status < 400:
                return status, b""

            limit = self._max_reply_bytes
            buf = bytearray()
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError("timed out")
                if conn.sock is not None:
                    conn.sock.settimeout(remaining)
                to_read = min(_READ_CHUNK_BYTES, limit + 1 - len(buf))
                chunk = resp.read(to_read)
                if not chunk:
                    break
                buf.extend(chunk)
                if len(buf) > limit:
                    raise _OversizedReply()
            return status, bytes(buf)
        finally:
            conn.close()

    def _send_for_reply(self, body: bytes) -> BrokerReply:
        try:
            status, raw = self._post(body)
        except Exception:  # noqa: BLE001 - link calls must never raise
            return BrokerReply.unavailable(reason="broker_fault")

        # Every non-200 (including HTTP 403) means a broken link, not an engine denial.
        if status != 200:
            return BrokerReply.unavailable(reason="broker_fault")

        try:
            parsed = wire.strict_json(raw)
            return reply_from_wire(parsed)
        except ValueError:
            return BrokerReply.unavailable(reason="broker_fault")

    def call(self, frame: AdmittedFrame) -> BrokerReply:
        """Send one admitted frame to the engine. Never raises."""
        try:
            if not isinstance(frame, AdmittedFrame):
                return BrokerReply.unavailable(reason="broker_fault")
            now = int(self._clock())
            body = wire.seal_op(self._signer, frame, audience=self._audience, now=now)
        except Exception:  # noqa: BLE001 - BrokerLink must never raise
            return BrokerReply.unavailable(reason="broker_fault")
        return self._send_for_reply(body)

    def control(
        self, action: str, person: str | None, params: dict[str, Any]
    ) -> BrokerReply:
        """Send one signed control frame to the engine. Never raises."""
        try:
            now = int(self._clock())
            nonce = secrets.token_hex(16)
            body = wire.seal_control(
                self._signer,
                audience=self._audience,
                now=now,
                nonce=nonce,
                action=action,
                person=person,
                params=params,
            )
        except Exception:  # noqa: BLE001 - control must never raise
            return BrokerReply.unavailable(reason="broker_fault")
        return self._send_for_reply(body)

    def describe_full(self) -> dict[str, Any]:
        """Ask the engine for its description and refusal counts. Raises `LinkError` on fault."""
        try:
            now = int(self._clock())
            nonce = secrets.token_hex(16)
            body = wire.seal_describe(
                self._signer, audience=self._audience, now=now, nonce=nonce
            )
            status, raw = self._post(body)
        except Exception:  # noqa: BLE001 - mask transport details
            raise LinkError("describe failed") from None

        if status != 200:
            raise LinkError("describe failed")
        try:
            parsed = wire.strict_json(raw)
            return _parse_describe_reply(parsed)
        except ValueError:
            raise LinkError("describe failed") from None

    def describe(self) -> dict[str, Any]:
        """Ask the engine to describe its connections. Raises `LinkError` on any fault."""
        return self.describe_full()["result"]
