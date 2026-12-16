"""Engine-side HTTP server that accepts only front-signed frames.

Inferred · Builder B1, 16 Dec 2026.

Runs on `http.server.ThreadingHTTPServer`. Exposes only `POST /frame` and
`GET /healthz`. Verifies every frame with `licit.wire.open_body`, claims its
ref once in `licit.ledger.Ledger`, dispatches ops, control actions and
describe calls, and masks every refusal to `403 {"ok":false,"error":"denied"}`.
"""

from __future__ import annotations

import io
import ipaddress
import json
import math
import re
import socket
import sys
import threading
import time
from collections.abc import Callable, Mapping
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from . import signing, wire
from .ledger import MAX_FIELD_LEN, Ledger, LedgerUnavailable
from .link import reply_to_wire
from .ports import BrokerReply, Engine

DEFAULT_MAX_REPLY_BYTES = 1_500_000
DEFAULT_REQUEST_TIMEOUT_S = 10.0
_MAX_CONCURRENT_HANDLERS = 32
_HEALTHZ_BODY = b'{"ok":true}'
_DENIED_BODY = b'{"ok":false,"error":"denied"}'
_KID_RE = re.compile(r"^[0-9a-f]{%d}$" % signing.KEY_ID_HEX)
_DIGITS_RE = re.compile(r"^[0-9]+$")


class _DeadlineSocketIO(io.RawIOBase):
    """Socket reader that enforces one total monotonic deadline across all reads."""

    def __init__(self, sock: socket.socket, deadline: float) -> None:
        self._sock = sock
        self._deadline = deadline

    def readable(self) -> bool:
        return True

    def readinto(self, b: Any) -> int:
        remaining = self._deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("request deadline exceeded")
        self._sock.settimeout(remaining)
        return self._sock.recv_into(b)


def _is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _validate_trusted_keys(trusted_keys: Any) -> dict[str, bytes]:
    if not isinstance(trusted_keys, Mapping) or not trusted_keys:
        raise ValueError("trusted_keys must be a non-empty mapping")
    out: dict[str, bytes] = {}
    for kid, pub in trusted_keys.items():
        if not isinstance(kid, str) or _KID_RE.fullmatch(kid) is None:
            raise ValueError(
                f"trusted key id must be {signing.KEY_ID_HEX} lowercase hex characters"
            )
        if not isinstance(pub, (bytes, bytearray)) or len(pub) != signing.PUBLIC_KEY_BYTES:
            raise ValueError("trusted public key must be 32 bytes")
        pub_bytes = bytes(pub)
        if signing.key_id(pub_bytes) != kid:
            raise ValueError("trusted key id does not match public key")
        out[kid] = pub_bytes
    return out


def _encode_json(obj: Any) -> bytes:
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode(
        "ascii"
    )


def _encode_reply(reply: BrokerReply) -> bytes:
    return _encode_json(reply_to_wire(reply))


class _QuietThreadingHTTPServer(ThreadingHTTPServer):
    # Linux: SO_REUSEADDR only lets a restart rebind past old TIME_WAIT connections; it never
    # lets a second socket take a port someone is listening on. A live upgrade on 16 Dec 2026
    # left the broker unable to rebind for about 45 s without it. On macOS and BSD the same flag
    # would allow port shadowing, so it stays off there.
    allow_reuse_address = sys.platform.startswith("linux")
    daemon_threads = True
    request_queue_size = 64

    def __init__(self, server_address: Any, RequestHandlerClass: Any) -> None:
        self._handler_sem = threading.BoundedSemaphore(_MAX_CONCURRENT_HANDLERS)
        super().__init__(server_address, RequestHandlerClass)

    def process_request(self, request: Any, client_address: Any) -> None:
        if not self._handler_sem.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._handler_sem.release()
            self.shutdown_request(request)
            raise

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._handler_sem.release()

    def handle_error(self, request: Any, client_address: Any) -> None:
        # Never print tracebacks, bodies or request data to stderr.
        return


class _QuietThreadingHTTPServer6(_QuietThreadingHTTPServer):
    address_family = socket.AF_INET6


class EngineServer:
    """HTTP server for one engine (broker or relay)."""

    def __init__(
        self,
        engine: Engine,
        *,
        audience: str,
        trusted_keys: Mapping[str, bytes],
        ledger: Ledger,
        describe: Callable[[], dict[str, Any]],
        control: Callable[[str, str | None, dict[str, Any]], BrokerReply] | None = None,
        bind: tuple[str, int] = ("127.0.0.1", 0),
        allow_non_loopback: bool = False,
        clock: Callable[[], float] = time.time,
        max_reply_bytes: int = DEFAULT_MAX_REPLY_BYTES,
        request_timeout_s: float = DEFAULT_REQUEST_TIMEOUT_S,
    ) -> None:
        if not isinstance(engine, Engine) or not callable(getattr(engine, "handle", None)):
            raise ValueError("engine must implement ports.Engine")
        if audience not in wire.AUDIENCES:
            raise ValueError(f"unknown audience: {audience!r}")
        validated_keys = _validate_trusted_keys(trusted_keys)
        if not all(
            callable(getattr(ledger, m, None)) for m in ("claim", "refuse", "record", "counts")
        ):
            raise ValueError("ledger must provide claim, refuse, record and counts")
        if not callable(describe):
            raise ValueError("describe must be callable")
        if control is not None and not callable(control):
            raise ValueError("control must be callable or None")
        if type(allow_non_loopback) is not bool:
            raise ValueError("allow_non_loopback must be a bool")
        if (
            not isinstance(bind, tuple)
            or len(bind) != 2
            or not isinstance(bind[0], str)
            or not bind[0]
            or type(bind[1]) is not int
            or not (0 <= bind[1] <= 65535)
        ):
            raise ValueError("bind must be a (host, port) tuple")
        if not allow_non_loopback and not _is_loopback(bind[0]):
            raise ValueError("non-loopback bind requires allow_non_loopback=True")
        if not callable(clock):
            raise ValueError("clock must be callable")
        if type(max_reply_bytes) is not int or max_reply_bytes <= 0:
            raise ValueError("max_reply_bytes must be a positive integer")
        if (
            isinstance(request_timeout_s, bool)
            or not isinstance(request_timeout_s, (int, float))
            or not math.isfinite(request_timeout_s)
            or request_timeout_s <= 0
        ):
            raise ValueError("request_timeout_s must be a positive finite number")

        self._engine = engine
        self._audience = audience
        self._trusted_keys = validated_keys
        self._ledger = ledger
        self._describe = describe
        self._control = control
        self._bind = bind
        self._clock = clock
        self._max_reply_bytes = max_reply_bytes
        self._request_timeout_s = float(request_timeout_s)

        self._lock = threading.Lock()
        self._httpd: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self._address: tuple[str, int] | None = None

    def __repr__(self) -> str:
        return f"EngineServer(audience={self._audience!r}, address={self._address!r})"

    @property
    def address(self) -> tuple[str, int]:
        if self._address is None:
            raise RuntimeError("server is not running")
        return self._address

    def __enter__(self) -> EngineServer:
        self.start()
        return self

    def __exit__(self, *_: Any) -> None:
        self.stop()

    def start(self) -> None:
        with self._lock:
            if self._httpd is not None:
                raise RuntimeError("server already started")
            handler_cls = self._make_handler_class()
            server_cls: type[ThreadingHTTPServer] = _QuietThreadingHTTPServer
            try:
                if ipaddress.ip_address(self._bind[0]).version == 6:
                    server_cls = _QuietThreadingHTTPServer6
            except ValueError:
                pass
            httpd = server_cls(self._bind, handler_cls)
            raw_addr = httpd.server_address
            self._address = (str(raw_addr[0]), int(raw_addr[1]))
            self._httpd = httpd
            thread = threading.Thread(
                target=httpd.serve_forever,
                kwargs={"poll_interval": 0.05},
                name=f"licit-engine-{self._audience}",
                daemon=True,
            )
            self._thread = thread
            thread.start()

    def stop(self) -> None:
        with self._lock:
            httpd = self._httpd
            thread = self._thread
            self._httpd = None
            self._thread = None
            self._address = None
        if httpd is not None:
            httpd.shutdown()
            if thread is not None:
                thread.join(timeout=5.0)
            httpd.server_close()

    def _now(self) -> int:
        return int(self._clock())

    def _safe_refuse(self, reason: str, *, kid: str | None, now: int) -> None:
        try:
            self._ledger.refuse(reason, kid=kid, now=now)
        except (LedgerUnavailable, ValueError):
            pass

    def _handle_frame_bytes(self, body: bytes) -> tuple[int, bytes]:
        now = self._now()
        try:
            opened = wire.open_body(
                body,
                trusted_keys=self._trusted_keys,
                audience=self._audience,
                now=now,
            )
        except wire.Refused as exc:
            self._safe_refuse(exc.reason, kid=exc.kid, now=now)
            return 403, _DENIED_BODY
        except ValueError:
            self._safe_refuse("malformed", kid=None, now=now)
            return 403, _DENIED_BODY

        if isinstance(opened, wire.OpenedOp) and (
            len(opened.frame.principal) > MAX_FIELD_LEN
            or len(opened.frame.operation) > MAX_FIELD_LEN
        ):
            self._safe_refuse("malformed", kid=opened.kid, now=now)
            return 403, _DENIED_BODY

        try:
            claimed = self._ledger.claim(opened.ref, opened.exp, now)
        except (LedgerUnavailable, ValueError):
            return 200, _encode_reply(BrokerReply.unavailable(reason="broker_fault"))

        if not claimed:
            self._safe_refuse("replayed", kid=opened.kid, now=now)
            return 403, _DENIED_BODY

        if isinstance(opened, wire.OpenedDescribe):
            return self._run_describe()
        if isinstance(opened, wire.OpenedControl):
            return self._run_control(opened, now=now)
        return self._run_op(opened, now=now)

    def _run_describe(self) -> tuple[int, bytes]:
        try:
            info = self._describe()
            if not isinstance(info, dict):
                return 200, _encode_reply(BrokerReply.unavailable(reason="broker_fault"))
            raw_counts = self._ledger.counts()
            refusals = {
                reason: count
                for reason, count in raw_counts.items()
                if isinstance(reason, str)
                and reason in wire.REFUSALS
                and type(count) is int
                and count >= 0
            }
            payload = _encode_json(
                {"ok": True, "result": info, "ledger": {"refusals": refusals}}
            )
        except Exception:  # noqa: BLE001 - never leak describe or ledger errors
            return 200, _encode_reply(BrokerReply.unavailable(reason="broker_fault"))

        if len(payload) > self._max_reply_bytes:
            return 200, _encode_reply(
                BrokerReply.unavailable(message="Reply too large", reason="reply_too_large")
            )
        return 200, payload

    def _finish_reply(
        self,
        raw_reply: Any,
        *,
        ref: str,
        principal: str,
        operation: str,
        now: int,
    ) -> tuple[int, bytes]:
        if isinstance(raw_reply, BrokerReply):
            reply = raw_reply
        else:
            reply = BrokerReply.unavailable(reason="broker_fault")

        try:
            payload = _encode_reply(reply)
        except (TypeError, ValueError):
            reply = BrokerReply.unavailable(reason="broker_fault")
            payload = _encode_reply(reply)

        if len(payload) > self._max_reply_bytes:
            reply = BrokerReply.unavailable(
                message="Reply too large", reason="reply_too_large"
            )
            payload = _encode_reply(reply)

        outcome = "ok" if reply.ok else str(reply.error)
        try:
            self._ledger.record(ref, principal, operation, outcome, now=now)
        except (LedgerUnavailable, ValueError):
            return 200, _encode_reply(BrokerReply.unavailable(reason="broker_fault"))

        return 200, payload

    def _run_control(self, opened: wire.OpenedControl, *, now: int) -> tuple[int, bytes]:
        if self._control is None:
            raw_reply: Any = BrokerReply.denied()
        else:
            try:
                raw_reply = self._control(opened.action, opened.person, opened.params)
            except Exception:  # noqa: BLE001 - control must not raise; never leak text
                raw_reply = BrokerReply.unavailable(reason="broker_fault")
        principal = opened.person if opened.person is not None else "-"
        return self._finish_reply(
            raw_reply,
            ref=opened.ref,
            principal=principal,
            operation=f"control:{opened.action}",
            now=now,
        )

    def _run_op(self, opened: wire.OpenedOp, *, now: int) -> tuple[int, bytes]:
        frame = opened.frame
        try:
            raw_reply: Any = self._engine.handle(frame)
        except Exception:  # noqa: BLE001 - engine must not raise; never leak text
            raw_reply = BrokerReply.unavailable(reason="broker_fault")
        return self._finish_reply(
            raw_reply,
            ref=opened.ref,
            principal=frame.principal,
            operation=frame.operation,
            now=now,
        )

    def _make_handler_class(self) -> type[BaseHTTPRequestHandler]:
        outer = self

        class _Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            timeout = outer._request_timeout_s

            def setup(self) -> None:
                self._req_deadline = time.monotonic() + outer._request_timeout_s
                super().setup()
                old_rfile = self.rfile
                self.rfile = io.BufferedReader(
                    _DeadlineSocketIO(self.connection, self._req_deadline)
                )
                old_rfile.close()

            def version_string(self) -> str:
                return "licit"

            def log_message(self, format: str, *args: Any) -> None:
                return

            def send_error(
                self,
                code: int,
                message: str | None = None,
                explain: str | None = None,
            ) -> None:
                self.close_connection = True
                try:
                    self._send_bytes(code, b"")
                except OSError:
                    pass

            def _send_bytes(
                self, status: int, body: bytes, *, content_type: str | None = None
            ) -> None:
                self.close_connection = True
                self.connection.settimeout(min(outer._request_timeout_s, 10.0))
                self.send_response(status)
                if content_type is not None:
                    self.send_header("Content-Type", content_type)
                    self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                if body:
                    self.wfile.write(body)

            def _send_404(self) -> None:
                self._send_bytes(404, b"")

            def _send_denied(self) -> None:
                self._send_bytes(403, _DENIED_BODY, content_type="application/json")

            def do_GET(self) -> None:
                if self.path == "/healthz":
                    self._send_bytes(200, _HEALTHZ_BODY, content_type="application/json")
                    return
                self._send_404()

            def do_POST(self) -> None:
                if self.path != "/frame":
                    self._send_404()
                    return

                if self.headers.get_all("Transfer-Encoding"):
                    outer._safe_refuse("malformed", kid=None, now=outer._now())
                    self._send_denied()
                    return

                cl_values = self.headers.get_all("Content-Length")
                if not cl_values or len(cl_values) != 1:
                    outer._safe_refuse("malformed", kid=None, now=outer._now())
                    self._send_denied()
                    return

                raw_cl = cl_values[0].strip()
                if _DIGITS_RE.fullmatch(raw_cl) is None:
                    outer._safe_refuse("malformed", kid=None, now=outer._now())
                    self._send_denied()
                    return

                content_length = int(raw_cl)
                if content_length <= 0 or content_length > wire.MAX_FRAME_BYTES:
                    outer._safe_refuse("malformed", kid=None, now=outer._now())
                    self._send_denied()
                    return

                try:
                    body = self.rfile.read(content_length)
                except OSError:
                    outer._safe_refuse("malformed", kid=None, now=outer._now())
                    self.close_connection = True
                    try:
                        self._send_denied()
                    except OSError:
                        pass
                    return

                if len(body) != content_length:
                    outer._safe_refuse("malformed", kid=None, now=outer._now())
                    self._send_denied()
                    return

                status, payload = outer._handle_frame_bytes(body)
                self._send_bytes(status, payload, content_type="application/json")

            def do_PUT(self) -> None:
                self._send_404()

            def do_DELETE(self) -> None:
                self._send_404()

            def do_PATCH(self) -> None:
                self._send_404()

            def do_HEAD(self) -> None:
                self._send_404()

            def do_OPTIONS(self) -> None:
                self._send_404()

        return _Handler
