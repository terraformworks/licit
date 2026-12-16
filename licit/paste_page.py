"""One-time local page for pasting one key into Licit's safe (`spec/licit.md` §8).

Binds `127.0.0.1` on an ephemeral port only. Accepts a single POST with a
matching secret path token, saves through `SafeWriter`, and dies permanently.
Never logs bodies, echoes values, or loads external resources.
"""

from __future__ import annotations

import hmac
import html
import http.server
import math
import secrets
import threading
import time
import urllib.parse
from collections.abc import Callable
from typing import Any

from .ports import SafeWriter, valid_person, valid_slot

MAX_BODY_BYTES = 32 * 1024
DEFAULT_TTL_S = 120.0
_SAVED_BODY = b"Saved. You can close this tab."
_NOT_FOUND_BODY = b"Not found."

_SECURITY_HEADERS: tuple[tuple[str, str], ...] = (
    ("Cache-Control", "no-store"),
    (
        "Content-Security-Policy",
        "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'",
    ),
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "no-referrer"),
)


def _render_form(slot: str, owner: str | None) -> bytes:
    escaped_slot = html.escape(slot, quote=True)
    scope = (
        f"private ({html.escape(owner, quote=True)})"
        if owner is not None
        else "shared"
    )
    doc = (
        "<!doctype html>"
        "<html lang=\"en\"><head><meta charset=\"utf-8\">"
        "<title>Licit key paste</title>"
        "<style>"
        "body{font-family:system-ui,sans-serif;max-width:30rem;margin:3rem auto;padding:0 1rem;}"
        "input,button{font-size:1rem;padding:.5rem;margin-top:.5rem;}"
        "input{width:100%;box-sizing:border-box;}"
        "</style></head><body>"
        f"<h1>Set key for <code>{escaped_slot}</code></h1>"
        f"<p>Scope: {scope}. This page works once.</p>"
        "<form method=\"post\" action=\"\">"
        "<label for=\"v\">Value</label>"
        "<input id=\"v\" name=\"value\" type=\"password\" autocomplete=\"off\" required autofocus>"
        "<button type=\"submit\">Save</button>"
        "</form></body></html>"
    )
    return doc.encode("utf-8")


class _SilentHTTPServer(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = False

    def handle_error(self, request: Any, client_address: Any) -> None:
        # Never print request tracebacks to stderr.
        return


class PastePage:
    """One-time localhost form that writes a single pasted value to `writer`."""

    def __init__(
        self,
        writer: SafeWriter,
        *,
        slot: str,
        owner: str | None = None,
        ttl_s: float = DEFAULT_TTL_S,
        clock: Callable[[], float] = time.time,
        port: int = 0,
        bind_all: bool = False,
    ) -> None:
        if not isinstance(writer, SafeWriter):
            raise TypeError("writer must implement SafeWriter")
        if not valid_slot(slot):
            raise ValueError("bad slot name")
        if owner is not None and not valid_person(owner):
            raise ValueError("bad owner")
        if isinstance(ttl_s, bool) or not isinstance(ttl_s, (int, float)):
            raise ValueError("ttl_s must be a positive number")
        if not math.isfinite(ttl_s) or ttl_s <= 0:
            raise ValueError("ttl_s must be a positive number")
        if not callable(clock):
            raise TypeError("clock must be callable")
        if type(port) is not int or not 0 <= port <= 65535:
            raise ValueError("port must be an integer between 0 and 65535")
        if type(bind_all) is not bool:
            raise TypeError("bind_all must be a bool")

        self._writer = writer
        self._slot = slot
        self._owner = owner
        self._clock = clock
        self._deadline = float(clock()) + float(ttl_s)
        self._page_id = secrets.token_urlsafe(24)
        self._form_body = _render_form(slot, owner)

        self._lock = threading.Lock()
        self._used = False
        self._saved = False
        self._closed = False
        self._done = threading.Event()

        page = self

        class _Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def version_string(self) -> str:
                return "licit"

            def log_message(self, format: str, *args: Any) -> None:
                return

            def log_error(self, format: str, *args: Any) -> None:
                return

            def send_error(
                self,
                code: int,
                message: str | None = None,
                explain: str | None = None,
            ) -> None:
                self._refuse(send_body=(self.command != "HEAD"))

            def _send(
                self,
                status: int,
                body: bytes,
                *,
                content_type: str,
                send_body: bool = True,
            ) -> None:
                self.send_response(status)
                for name, val in _SECURITY_HEADERS:
                    self.send_header(name, val)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.close_connection = True
                if send_body and body:
                    self.wfile.write(body)

            def _refuse(self, *, send_body: bool = True) -> None:
                self._send(
                    404,
                    _NOT_FOUND_BODY,
                    content_type="text/plain; charset=utf-8",
                    send_body=send_body,
                )

            def _check_request_allowed(self) -> bool:
                port = page._port
                hosts = self.headers.get_all("Host")
                if not hosts or len(hosts) != 1:
                    return False
                host = hosts[0].strip().lower()
                if host not in (f"127.0.0.1:{port}", f"localhost:{port}"):
                    return False

                origins = self.headers.get_all("Origin")
                if origins is not None:
                    if len(origins) != 1 or origins[0].strip().lower() != f"http://{host}":
                        return False

                path = self.path
                if not path.startswith("/k/") or "?" in path or "#" in path:
                    return False
                candidate = path[3:]
                if "/" in candidate or not hmac.compare_digest(candidate, page._page_id):
                    return False

                if page._is_dead():
                    return False
                return True

            def do_GET(self) -> None:
                if not self._check_request_allowed():
                    self._refuse()
                    return
                self._send(200, page._form_body, content_type="text/html; charset=utf-8")

            def do_POST(self) -> None:
                if not self._check_request_allowed():
                    self._refuse()
                    return
                if self.headers.get_all("Transfer-Encoding") is not None:
                    self._refuse()
                    return
                cl_headers = self.headers.get_all("Content-Length")
                if not cl_headers or len(cl_headers) != 1:
                    self._refuse()
                    return
                cl_text = cl_headers[0].strip()
                if not cl_text.isascii() or not cl_text.isdigit():
                    self._refuse()
                    return
                length = int(cl_text)
                if length <= 0 or length > MAX_BODY_BYTES:
                    self._refuse()
                    return

                raw_body = self.rfile.read(length)
                if len(raw_body) != length or len(raw_body) > MAX_BODY_BYTES:
                    del raw_body
                    self._refuse()
                    return

                val: str | None = None
                try:
                    decoded = raw_body.decode("utf-8")
                    del raw_body
                    parsed = urllib.parse.parse_qs(
                        decoded, keep_blank_values=True, strict_parsing=False
                    )
                    del decoded
                    if set(parsed) != {"value"} or len(parsed["value"]) != 1:
                        self._refuse()
                        return
                    val = parsed["value"][0]
                    del parsed
                    saved = page._store_once(val)
                except (UnicodeDecodeError, ValueError):
                    self._refuse()
                    return
                finally:
                    del val

                if not saved:
                    self._refuse()
                    return
                self._send(200, _SAVED_BODY, content_type="text/plain; charset=utf-8")

            def __getattr__(self, name: str) -> Any:
                if name.startswith("do_"):
                    return lambda: self._refuse(send_body=(self.command != "HEAD"))
                raise AttributeError(name)

        bind_host = "0.0.0.0" if bind_all else "127.0.0.1"
        self._server = _SilentHTTPServer((bind_host, port), _Handler)
        self._port = int(self._server.server_address[1])
        self._thread = threading.Thread(
            target=self._server.serve_forever,
            kwargs={"poll_interval": 0.05},
            daemon=True,
        )
        self._thread.start()

    def __repr__(self) -> str:
        return f"PastePage(slot={self._slot!r})"

    def __str__(self) -> str:
        return repr(self)

    def __enter__(self) -> PastePage:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    def _is_expired(self) -> bool:
        return float(self._clock()) >= self._deadline

    def _is_dead(self) -> bool:
        with self._lock:
            return self._used or self._closed or self._is_expired()

    def _store_once(self, value: str) -> bool:
        with self._lock:
            if self._used or self._closed or self._is_expired():
                return False
            try:
                self._writer.put(self._slot, value, owner=self._owner)
            except Exception:  # noqa: BLE001 - never leak storage errors to the HTTP reply
                return False
            self._used = True
            self._saved = True
            self._done.set()
            return True

    def url(self) -> str:
        return f"http://127.0.0.1:{self._port}/k/{self._page_id}"

    def wait(self, timeout_s: float | None = None) -> bool:
        """Wait until a value is saved, the page expires/closes, or `timeout_s` elapses."""
        if timeout_s is not None:
            if (
                isinstance(timeout_s, bool)
                or not isinstance(timeout_s, (int, float))
                or not math.isfinite(timeout_s)
                or timeout_s < 0
            ):
                raise ValueError("timeout_s must be a non-negative number")
        mono_deadline = None if timeout_s is None else (time.monotonic() + float(timeout_s))
        while True:
            with self._lock:
                if self._saved:
                    return True
                if self._closed or self._is_expired():
                    return False
            if mono_deadline is not None:
                rem = mono_deadline - time.monotonic()
                if rem <= 0:
                    return self._saved
                step = min(0.02, rem)
            else:
                step = 0.02
            self._done.wait(step)

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            self._done.set()
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=2.0)
