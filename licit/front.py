"""HTTP front for Licit: MCP, device pairing, and health check.

Inferred · Builder C1, 16 Dec 2026 (revised after design review F-06, F-13).

Runs on `http.server.ThreadingHTTPServer`. Exposes only `POST /mcp`,
`POST /pair/start`, `POST /pair/status`, and `GET /healthz`. Everything else is
404. Preserves repeated HTTP headers via `get_all` for the gateway and rejects
repeated `licit-*` headers with 401. Never logs request bodies, arguments,
results, or header values. Errors carry no detail.
"""

from __future__ import annotations

import ipaddress
import json
import re
import socket
import threading
import time
from collections import deque
from collections.abc import Callable, Collection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Self

from connectors.base import Unavailable
from core.control import RateLimiter

from . import devices, ports, signing, wire
from .store import LicitStore

MAX_MCP_BYTES = 64 * 1024
MAX_PAIR_BYTES = 1024
DEFAULT_PAIR_RATE_REQUESTS = 10
DEFAULT_PAIR_RATE_WINDOW_S = 60.0
DEFAULT_PAIR_STATUS_RATE_REQUESTS = 30
DEFAULT_PAIR_STATUS_RATE_WINDOW_S = 60.0
_MAX_STATUS_BUCKETS = 256

_EMPTY_JSON = b"{}"
_HEALTHZ_BODY = b'{"ok":true}'
_DIGITS_RE = re.compile(r"^[0-9]+$")


def _is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _normalize_origins(origins: Collection[str]) -> tuple[str, ...]:
    if isinstance(origins, (str, bytes)) or not isinstance(origins, Collection) or not origins:
        raise ValueError("origins must be a non-empty collection of http(s) origins")
    out: list[str] = []
    for item in origins:
        norm = wire.normalize_origin(item)
        if norm not in out:
            out.append(norm)
    return tuple(out)


def _bound_origin(host: str, port: int) -> str:
    host_part = f"[{host}]" if ":" in host else host
    return wire.normalize_origin(f"http://{host_part}:{port}")


def _encode_json(obj: Any) -> bytes:
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode(
        "ascii"
    )


class _QuietThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 64

    def handle_error(self, request: Any, client_address: Any) -> None:
        # Never print tracebacks, bodies, or headers to stderr.
        return


class _QuietThreadingHTTPServer6(_QuietThreadingHTTPServer):
    address_family = socket.AF_INET6


class _DeviceRateLimiter:
    """Bounded per-device sliding-window rate limiter for `/pair/status` (F-04)."""

    def __init__(
        self,
        *,
        max_requests: int,
        window_seconds: float,
        clock: Callable[[], float],
    ) -> None:
        self._max_requests = max_requests
        self._window_seconds = window_seconds
        self._clock = clock
        self._lock = threading.Lock()
        self._hits: dict[str, deque[float]] = {}

    def allow(self, device_id: str) -> bool:
        now = float(self._clock())
        cutoff = now - self._window_seconds
        with self._lock:
            if len(self._hits) >= _MAX_STATUS_BUCKETS and device_id not in self._hits:
                stale = [k for k, q in self._hits.items() if not q or q[-1] <= cutoff]
                for k in stale:
                    del self._hits[k]
                if len(self._hits) >= _MAX_STATUS_BUCKETS:
                    return False
            bucket = self._hits.get(device_id)
            if bucket is None:
                bucket = deque()
                self._hits[device_id] = bucket
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if len(bucket) >= self._max_requests:
                return False
            bucket.append(now)
            return True


class FrontApp:
    """Licit HTTP front server."""

    def __init__(
        self,
        store: LicitStore,
        gateway: Any,
        verifier: ports.CallerVerifier,
        *,
        bind: tuple[str, int] = ("127.0.0.1", 0),
        allow_non_loopback: bool = False,
        origins: Collection[str] | None = None,
        clock: Callable[[], float] = time.time,
        pair_rate_limit_requests: int = DEFAULT_PAIR_RATE_REQUESTS,
        pair_rate_limit_window_s: float = DEFAULT_PAIR_RATE_WINDOW_S,
        pair_status_rate_limit_requests: int = DEFAULT_PAIR_STATUS_RATE_REQUESTS,
        pair_status_rate_limit_window_s: float = DEFAULT_PAIR_STATUS_RATE_WINDOW_S,
        max_mcp_bytes: int = MAX_MCP_BYTES,
        max_pair_bytes: int = MAX_PAIR_BYTES,
    ) -> None:
        if not isinstance(store, LicitStore):
            raise TypeError("store must be a LicitStore")
        if not callable(getattr(gateway, "handle", None)):
            raise TypeError("gateway must provide handle(identity, body, headers=None)")
        if not isinstance(verifier, ports.CallerVerifier) or not callable(
            getattr(verifier, "verify", None)
        ):
            raise TypeError("verifier must implement ports.CallerVerifier")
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
        if (allow_non_loopback or not _is_loopback(bind[0])) and origins is None:
            raise ValueError("non-loopback bind requires explicit origins")
        if not callable(clock):
            raise TypeError("clock must be callable")
        if type(max_mcp_bytes) is not int or max_mcp_bytes <= 0:
            raise ValueError("max_mcp_bytes must be a positive integer")
        if type(max_pair_bytes) is not int or max_pair_bytes <= 0:
            raise ValueError("max_pair_bytes must be a positive integer")
        if type(pair_rate_limit_requests) is not int or pair_rate_limit_requests <= 0:
            raise ValueError("pair_rate_limit_requests must be a positive integer")
        if (
            isinstance(pair_rate_limit_window_s, bool)
            or not isinstance(pair_rate_limit_window_s, (int, float))
            or pair_rate_limit_window_s <= 0
        ):
            raise ValueError("pair_rate_limit_window_s must be positive")
        if (
            type(pair_status_rate_limit_requests) is not int
            or pair_status_rate_limit_requests <= 0
        ):
            raise ValueError("pair_status_rate_limit_requests must be a positive integer")
        if (
            isinstance(pair_status_rate_limit_window_s, bool)
            or not isinstance(pair_status_rate_limit_window_s, (int, float))
            or pair_status_rate_limit_window_s <= 0
        ):
            raise ValueError("pair_status_rate_limit_window_s must be positive")

        explicit_origins = None if origins is None else _normalize_origins(origins)

        self._store = store
        self._gateway = gateway
        self._verifier = verifier
        self._bind = bind
        self._explicit_origins = explicit_origins
        self._effective_origins: tuple[str, ...] | None = explicit_origins
        self._auto_wired_origins = False
        self._clock = clock
        self._max_mcp_bytes = max_mcp_bytes
        self._max_pair_bytes = max_pair_bytes
        self._pair_limiter = RateLimiter(
            max_requests=pair_rate_limit_requests,
            window_seconds=float(pair_rate_limit_window_s),
            clock=clock,
        )
        self._pair_status_limiter = _DeviceRateLimiter(
            max_requests=pair_status_rate_limit_requests,
            window_seconds=float(pair_status_rate_limit_window_s),
            clock=clock,
        )

        self._lock = threading.Lock()
        self._httpd: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self._address: tuple[str, int] | None = None

    def __repr__(self) -> str:
        return f"FrontApp(address={self._address!r})"

    @property
    def address(self) -> tuple[str, int]:
        if self._address is None:
            raise RuntimeError("server is not running")
        return self._address

    @property
    def origins(self) -> tuple[str, ...]:
        if self._effective_origins is None:
            raise RuntimeError("server is not running")
        return self._effective_origins

    @property
    def origin(self) -> str:
        return self.origins[0]

    def __enter__(self) -> Self:
        self.start()
        return self

    def __exit__(self, *_: object) -> None:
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
            if self._explicit_origins is not None:
                self._effective_origins = self._explicit_origins
            else:
                self._effective_origins = (_bound_origin(self._address[0], self._address[1]),)
            set_origins = getattr(self._verifier, "set_origins", None)
            if callable(set_origins) and (
                getattr(self._verifier, "origins", None) is None or self._auto_wired_origins
            ):
                set_origins(self._effective_origins)
                self._auto_wired_origins = True
            self._httpd = httpd
            thread = threading.Thread(
                target=httpd.serve_forever,
                kwargs={"poll_interval": 0.05},
                name="licit-front",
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
            if self._explicit_origins is None:
                self._effective_origins = None
        if httpd is not None:
            httpd.shutdown()
            if thread is not None:
                thread.join(timeout=5.0)
            httpd.server_close()

    def _record_unverified(self, reason: str | None) -> bool:
        try:
            self._store.receipt(
                principal="unmapped",
                binding=None,
                method="other",
                provider=None,
                operation=None,
                outcome="denied",
                reason=reason or "unmapped_identity",
            )
            return True
        except Exception:  # noqa: BLE001 - never leak store error details over HTTP
            return False

    def _verifier_reason(self) -> str:
        fn = getattr(self._verifier, "last_reason", None)
        if callable(fn):
            reason = fn()
            if isinstance(reason, str) and reason:
                return reason
        return "unmapped_identity"

    def _handle_mcp(
        self,
        body: bytes,
        headers: dict[str, str | list[str]],
        has_dup_licit: bool,
    ) -> tuple[int, bytes | None]:
        if has_dup_licit:
            self._record_unverified("malformed")
            return 401, _EMPTY_JSON

        req = ports.Request(method="POST", path="/mcp", headers=headers, body=body)
        try:
            caller = self._verifier.verify(req)
        except Exception:  # noqa: BLE001 - fail closed if a custom verifier raises
            caller = None

        if not isinstance(caller, ports.Caller):
            reason = self._verifier_reason()
            if reason == "unavailable":
                return 503, _EMPTY_JSON
            if reason == "nonce_cache_full":
                self._record_unverified(reason)
                return 503, _EMPTY_JSON
            self._record_unverified(reason)
            return 401, _EMPTY_JSON

        try:
            reply = self._gateway.handle(caller, body, headers)
        except Unavailable:
            return 503, _EMPTY_JSON
        except Exception:  # noqa: BLE001 - never leak internal errors
            return 500, _EMPTY_JSON

        if reply is None:
            return 202, None
        if not isinstance(reply, dict):
            return 500, _EMPTY_JSON
        try:
            return 200, _encode_json(reply)
        except (TypeError, ValueError):
            return 500, _EMPTY_JSON

    def _handle_pair_start(self, body: bytes) -> tuple[int, bytes]:
        if not body:
            return 400, _EMPTY_JSON
        try:
            obj = wire.strict_json(body)
        except ValueError:
            return 400, _EMPTY_JSON
        if not isinstance(obj, dict) or set(obj) != {"public_key", "label"}:
            return 400, _EMPTY_JSON
        try:
            pub_bytes = wire.b64u_decode(obj["public_key"], max_len=64)
        except ValueError:
            return 400, _EMPTY_JSON
        if len(pub_bytes) != signing.PUBLIC_KEY_BYTES:
            return 400, _EMPTY_JSON
        label = obj["label"]
        if not isinstance(label, str):
            return 400, _EMPTY_JSON

        try:
            device_id, code = devices.start_pairing(
                self._store,
                pub_bytes,
                label,
                clock=self._clock,
                rate_limiter=self._pair_limiter,
            )
        except devices.PairingRateLimited:
            return 429, _EMPTY_JSON
        except (devices.PairingFull, Unavailable):
            return 503, _EMPTY_JSON
        except (devices.PairingError, ValueError):
            return 400, _EMPTY_JSON
        except Exception:  # noqa: BLE001
            return 500, _EMPTY_JSON

        return 200, _encode_json({"device_id": device_id, "code": code})

    def _handle_pair_status(
        self,
        body: bytes,
        headers: dict[str, str | list[str]],
        has_dup_licit: bool,
    ) -> tuple[int, bytes]:
        if has_dup_licit:
            self._record_unverified("malformed")
            return 401, _EMPTY_JSON

        raw_dev = headers.get(wire.HEADER_DEVICE)
        if (
            isinstance(raw_dev, str)
            and wire._KID_RE.fullmatch(raw_dev) is not None
            and not self._pair_status_limiter.allow(raw_dev)
        ):
            return 429, _EMPTY_JSON

        req = ports.Request(method="POST", path="/pair/status", headers=headers, body=body)
        status_fn = getattr(self._verifier, "verify_pairing_status", None)
        approved: bool | None = None
        if callable(status_fn):
            try:
                approved = status_fn(req)
            except Exception:  # noqa: BLE001
                approved = None
        else:
            try:
                caller = self._verifier.verify(req)
                approved = True if isinstance(caller, ports.Caller) else None
            except Exception:  # noqa: BLE001
                approved = None

        if approved is None:
            reason = self._verifier_reason()
            if reason == "unavailable":
                return 503, _EMPTY_JSON
            if reason == "nonce_cache_full":
                self._record_unverified(reason)
                return 503, _EMPTY_JSON
            self._record_unverified(reason)
            return 401, _EMPTY_JSON
        return 200, _encode_json({"approved": bool(approved)})

    def _make_handler_class(self) -> type[BaseHTTPRequestHandler]:
        outer = self

        class _Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            timeout = 10.0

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
                    return

            def _send_bytes(
                self, status: int, body: bytes, *, content_type: str | None = None
            ) -> None:
                self.close_connection = True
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

            def _collect_headers(self) -> tuple[dict[str, str | list[str]], bool]:
                """Collect headers via `get_all`, preserving repeated headers (F-13)."""
                headers: dict[str, str | list[str]] = {}
                has_dup_licit = False
                seen: set[str] = set()
                for raw_key in self.headers:
                    key = raw_key.lower()
                    if key in seen:
                        continue
                    seen.add(key)
                    values = self.headers.get_all(raw_key) or []
                    if len(values) > 1:
                        if key.startswith("licit-"):
                            has_dup_licit = True
                        headers[key] = list(values)
                    elif len(values) == 1:
                        headers[key] = values[0]
                return headers, has_dup_licit

            def _read_bounded_body(self, max_bytes: int) -> tuple[int | None, bytes]:
                if self.headers.get_all("Transfer-Encoding"):
                    return 400, b""
                cl_values = self.headers.get_all("Content-Length")
                if not cl_values:
                    return None, b""
                if len(cl_values) != 1:
                    return 400, b""
                raw_cl = cl_values[0].strip()
                if _DIGITS_RE.fullmatch(raw_cl) is None:
                    return 400, b""
                length = int(raw_cl)
                if length > max_bytes:
                    return 413, b""
                if length == 0:
                    return None, b""
                try:
                    body = self.rfile.read(length)
                except OSError:
                    return 400, b""
                if len(body) != length:
                    return 400, b""
                return None, body

            def do_GET(self) -> None:
                if self.path == "/healthz":
                    self._send_bytes(200, _HEALTHZ_BODY, content_type="application/json")
                    return
                self._send_404()

            def do_POST(self) -> None:
                if self.path == "/mcp":
                    err_status, body = self._read_bounded_body(outer._max_mcp_bytes)
                    if err_status is not None:
                        self._send_bytes(err_status, _EMPTY_JSON, content_type="application/json")
                        return
                    headers, has_dup_licit = self._collect_headers()
                    status, payload = outer._handle_mcp(body, headers, has_dup_licit)
                    if payload is None:
                        self._send_bytes(status, b"")
                    else:
                        self._send_bytes(status, payload, content_type="application/json")
                    return

                if self.path == "/pair/start":
                    err_status, body = self._read_bounded_body(outer._max_pair_bytes)
                    if err_status is not None:
                        self._send_bytes(err_status, _EMPTY_JSON, content_type="application/json")
                        return
                    status, payload = outer._handle_pair_start(body)
                    self._send_bytes(status, payload, content_type="application/json")
                    return

                if self.path == "/pair/status":
                    err_status, body = self._read_bounded_body(outer._max_pair_bytes)
                    if err_status is not None:
                        self._send_bytes(err_status, _EMPTY_JSON, content_type="application/json")
                        return
                    headers, has_dup_licit = self._collect_headers()
                    status, payload = outer._handle_pair_status(body, headers, has_dup_licit)
                    self._send_bytes(status, payload, content_type="application/json")
                    return

                self._send_404()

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
