"""Connect routes for Licit v0: the front's side of "connect linear".


`start(cfg, *, store, relay_link, refresh_relay) -> ConnectRoutes` runs a small loopback
HTTP server on `cfg.oauth_port` inside the front process:
- `GET /oauth/client.json`: Licit's public OAuth client document (https origins only).
- `GET /oauth/callback?state=&code=&iss=`: finishes a connect through the relay.
- `POST /internal/connect`: console only, header `x-licit-console`.
- `POST /internal/disconnect`: console only, same header. Removes a relay connection
  (and its token in the relay's safe) when the relay agrees the person may.

Rules kept here: the code is never echoed, the query string is never logged, and
`state`, `code` and `iss` are size-capped and character-checked before forwarding.
After a connect finishes: `refresh_relay()` so the front stores the relay's new
description, then a private connection is granted to its owner only; a shared one
to nobody until an admin chooses.
"""

from __future__ import annotations

import hmac
import json
import logging
import threading
import time
import urllib.parse
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from licit.ports import Grant, valid_connection_name, valid_person
from licit.relay.oauth import client_metadata_document
from licit.v0config import V0Config

log = logging.getLogger("licit.connect")

CONSOLE_HEADER = "x-licit-console"
PENDING_TTL_S = 600
MAX_PENDING = 256
MAX_STATE = 512
MAX_CODE = 2048
MAX_ISS = 2048
MAX_TARGET = 2048
MAX_BODY = 16 * 1024
MAX_QUERY = 8 * 1024

PAGE_OK_PRIVATE = "Connected. You can close this tab."
PAGE_OK_SHARED = "Connected. An admin now chooses who gets it. You can close this tab."
PAGE_FAIL = "That link didn't work. Run connect again."
AGENT_PRIVATE_NOTE = (
    "This is a private tool, only for you. "
    "An admin connects shared tools from the dashboard."
)

_SECURITY_HEADERS = {
    "Cache-Control": "no-store",
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
    "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'",
    "X-Frame-Options": "DENY",
}


class ConnectRefused(Exception):
    """A connect that the relay or the checks refused. `code` is a short word."""

    def __init__(self, code: str, message: str, status: int) -> None:
        super().__init__(code)
        self.code = code
        self.message = message
        self.status = status


def _printable(value: str, *, allow_space: bool = False) -> bool:
    lo = 0x20 if allow_space else 0x21
    return all(lo <= ord(c) <= 0x7E for c in value)


def _page(text: str) -> bytes:
    return (
        "<!doctype html><html><head><meta charset=\"utf-8\"><title>Licit</title>"
        "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
        "<style>body{font:16px system-ui,sans-serif;margin:4rem auto;max-width:28rem;"
        "padding:0 1rem;color:#222}</style></head><body><p>"
        + text  # fixed strings only; never request data
        + "</p></body></html>"
    ).encode("utf-8")


def _read_token(path: str) -> str:
    try:
        token = Path(path).read_text(encoding="utf-8").strip()
    except OSError:
        raise ValueError("console_token_file is missing") from None
    if len(token) < 16:
        raise ValueError("console_token_file is empty or too short")
    return token


class ConnectRoutes:
    """The handle returned by `start`. `connect` is what `LicitDoor(connect=...)` takes."""

    def __init__(
        self,
        cfg: V0Config,
        *,
        store: Any,
        relay_link: Any,
        refresh_relay: Callable[[], Any],
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._cfg = cfg
        self._store = store
        self._link = relay_link
        self._refresh = refresh_relay
        self._clock = clock
        self._console_token = _read_token(cfg.console_token_file)
        self._lock = threading.Lock()
        # state -> (person, private, expires_at). Kept so the callback knows whose connect it is.
        self._pending: dict[str, tuple[str, bool, float]] = {}
        self._httpd: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    def __repr__(self) -> str:
        return f"ConnectRoutes(port={self.port!r})"

    # ------------------------------------------------------------ lifecycle

    @property
    def port(self) -> int | None:
        return int(self._httpd.server_address[1]) if self._httpd is not None else None

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def _start(self) -> None:
        httpd = ThreadingHTTPServer(("127.0.0.1", self._cfg.oauth_port), _make_handler(self))
        httpd.daemon_threads = True
        self._httpd = httpd
        self._thread = threading.Thread(
            target=httpd.serve_forever, kwargs={"poll_interval": 0.05},
            name="licit-connect-routes", daemon=True,
        )
        self._thread.start()

    def stop(self) -> None:
        httpd, self._httpd = self._httpd, None
        if httpd is not None:
            httpd.shutdown()
            httpd.server_close()
        if self._thread is not None:
            self._thread.join(timeout=5.0)
            self._thread = None

    # ------------------------------------------------------------ console check

    def console_ok(self, presented: str | None) -> bool:
        if not isinstance(presented, str) or not presented:
            return False
        return hmac.compare_digest(presented.encode("utf-8"), self._console_token.encode("utf-8"))

    # ------------------------------------------------------------ begin

    def begin(
        self, person: Any, target: Any, name: Any, private: Any, admin: Any = False
    ) -> str:
        """Start a connect. Returns the vendor's authorize URL or raises `ConnectRefused`."""
        if not valid_person(person):
            raise ConnectRefused("bad_person", "That person is not known.", 400)
        if (
            not isinstance(target, str)
            or not target.strip()
            or len(target) > MAX_TARGET
            or not _printable(target.strip())
        ):
            raise ConnectRefused("bad_target", "Give a server name or an https address.", 400)
        if name is not None and not valid_connection_name(name):
            raise ConnectRefused(
                "bad_name", "Names are lowercase letters and digits, starting with a letter.", 400
            )
        if not isinstance(private, bool):
            raise ConnectRefused("bad_request", "Say whether the tool is private.", 400)
        if not isinstance(admin, bool):
            raise ConnectRefused("bad_request", "Say whether the caller is an admin.", 400)
        try:
            known = self._store.has_person(person)
        except Exception:  # noqa: BLE001
            known = False
        if not known:
            raise ConnectRefused("bad_person", "That person is not known.", 400)
        if not private and admin and name is not None:
            try:
                taken = self._store.engine_for_connection(name)
            except Exception:  # noqa: BLE001
                taken = None
            if taken is not None:
                raise ConnectRefused("name_taken", "A tool with that name already exists.", 409)

        params: dict[str, Any] = {"target": target.strip(), "private": private}
        if name is not None:
            params["name"] = name
        if not private:
            params["admin"] = admin
        reply = self._link.control("begin_connect", person, params)
        if not reply.ok:
            if reply.error == "unavailable":
                raise ConnectRefused(
                    "relay_unavailable", "The connector service is not answering. Try again soon.", 409
                )
            if reply.error == "denied":
                raise ConnectRefused("refused", "That tool can't be connected under that name.", 403)
            raise ConnectRefused(
                "not_found", "Licit could not find that server. Try its https address.", 400
            )
        result = reply.result or {}
        auth_url, state = result.get("authorization_url"), result.get("state")
        if not isinstance(auth_url, str) or not isinstance(state, str) or not state:
            log.warning("connect begin: relay reply malformed")
            raise ConnectRefused("relay_unavailable", "The connector service gave a bad answer.", 409)
        now = self._clock()
        with self._lock:
            for k in [k for k, v in self._pending.items() if v[2] <= now]:
                self._pending.pop(k, None)
            if len(self._pending) >= MAX_PENDING:
                oldest = min(self._pending, key=lambda k: self._pending[k][2])
                self._pending.pop(oldest, None)
            self._pending[state] = (person, private, now + PENDING_TTL_S)
        log.info("connect begun")
        return auth_url

    def connect(self, person: str, target: str, name: str | None, private: bool) -> dict:
        """`LicitDoor(connect=...)` hook. An agent-started connect is always private."""
        _ = private
        try:
            return {
                "authorize_url": self.begin(person, target, name, True),
                "note": AGENT_PRIVATE_NOTE,
            }
        except ConnectRefused as exc:
            return {"error": exc.code, "message": exc.message}

    # ------------------------------------------------------------ disconnect

    def disconnect(self, person: Any, name: Any, admin: Any = False) -> None:
        """Remove relay connection `name` for `person`. Raises `ConnectRefused`.

        The relay decides: a private connection only by its owner, a shared one only
        with the console's admin flag. Any refusal reads as "not found", so this never
        says whether someone else's private connection exists.
        """
        if not valid_person(person) or not isinstance(admin, bool):
            raise ConnectRefused("bad_request", "Send person, name and admin.", 400)
        if not valid_connection_name(name):
            raise ConnectRefused("not_found", "That tool was not found.", 404)
        reply = self._link.control("disconnect", person, {"name": name, "admin": admin})
        if not reply.ok:
            if reply.error == "unavailable":
                raise ConnectRefused(
                    "relay_unavailable", "The connector service is not answering. Try again soon.", 409
                )
            raise ConnectRefused("not_found", "That tool was not found.", 404)
        try:
            self._refresh()
        except Exception:  # noqa: BLE001 - the periodic refresh catches up
            log.warning("disconnect: refresh_relay failed")
        log.info("disconnected")

    # ------------------------------------------------------------ finish

    def _take_pending(self, state: str) -> tuple[str, bool] | None:
        now = self._clock()
        with self._lock:
            found = None
            for key in list(self._pending):
                if hmac.compare_digest(key.encode("utf-8"), state.encode("utf-8")):
                    found = key
            if found is None:
                return None
            person, private, expires = self._pending.pop(found)
        if expires <= now:
            return None
        return person, private

    def finish(self, query: str) -> str:
        """Handle the callback query. Returns the fixed page text. Never raises."""
        try:
            return self._finish(query)
        except Exception:  # noqa: BLE001 - never leak detail
            log.warning("connect finish: fault")
            return PAGE_FAIL

    def _finish(self, query: str) -> str:
        if len(query) > MAX_QUERY:
            return PAGE_FAIL
        try:
            pairs = urllib.parse.parse_qsl(query, keep_blank_values=True, strict_parsing=False,
                                           max_num_fields=20)
        except ValueError:
            return PAGE_FAIL
        fields: dict[str, list[str]] = {}
        for k, v in pairs:
            fields.setdefault(k, []).append(v)
        for k in ("state", "code", "iss"):
            if len(fields.get(k, [])) > 1:
                return PAGE_FAIL
        state = (fields.get("state") or [""])[0]
        code = (fields.get("code") or [""])[0]
        iss_list = fields.get("iss")
        iss = iss_list[0] if iss_list else None
        if not state or len(state) > MAX_STATE or not _printable(state):
            log.info("connect finish: bad state")
            return PAGE_FAIL
        pending = self._take_pending(state)
        if pending is None:
            log.info("connect finish: unknown or expired state")
            return PAGE_FAIL
        person, private = pending
        if "error" in fields:
            log.info("connect finish: person declined at the vendor")
            return PAGE_FAIL
        if not code or len(code) > MAX_CODE or not _printable(code):
            log.info("connect finish: bad code")
            return PAGE_FAIL
        if iss is not None and (not iss or len(iss) > MAX_ISS or not _printable(iss)):
            log.info("connect finish: bad iss")
            return PAGE_FAIL

        params: dict[str, Any] = {"state": state, "code": code}
        if iss is not None:
            params["iss"] = iss
        reply = self._link.control("finish_connect", person, params)
        del code, params
        if not reply.ok:
            log.info("connect finish: relay said %s", reply.error)
            return PAGE_FAIL
        result = reply.result or {}
        name = result.get("name")
        owner = result.get("owner")
        if not valid_connection_name(name):
            log.warning("connect finish: relay reply malformed")
            return PAGE_FAIL

        try:
            self._refresh()
        except Exception:  # noqa: BLE001
            log.warning("connect finish: refresh_relay failed")
            return PAGE_FAIL

        if owner is None and not private:
            log.info("connect finished: shared, waiting for an admin")
            return f"{PAGE_OK_SHARED} Tool: {name}."
        if owner != person or not private:
            log.warning("connect finish: owner mismatch")
            return PAGE_FAIL
        try:
            visible = {c["name"] for c in self._store.connections_visible_to(person)}
            if name not in visible:
                log.warning("connect finish: store does not show the new connection")
                return PAGE_FAIL
            self._store.set_grant(
                person, name,
                Grant(principal=person, provider=name, workspace=name, resources=frozenset({"all"})),
            )
        except Exception:  # noqa: BLE001
            log.warning("connect finish: grant failed")
            return PAGE_FAIL
        log.info("connect finished: private, granted to its owner")
        return f"{PAGE_OK_PRIVATE} Tool: {name}."

    # ------------------------------------------------------------ client document

    def client_document(self) -> dict[str, Any] | None:
        origin = self._cfg.public_origin.rstrip("/")
        if not origin.startswith("https://"):
            return None
        try:
            return client_metadata_document(
                origin + "/oauth/client.json", redirect_uris=[origin + "/oauth/callback"]
            )
        except (ValueError, TypeError):
            return None


def relay_description_for_store(description: dict[str, Any]) -> dict[str, Any]:
    """Reshape the relay's `describe()` for `LicitStore.put_connections`.

    The relay names an operation's schema `inputSchema` (MCP spelling); the store wants
    `input_schema`. Everything else passes through unchanged.
    """
    conns_out = []
    for c in description.get("connections", []):
        c2 = dict(c)
        ops = []
        for op in c.get("operations", []):
            op2 = dict(op)
            if "input_schema" not in op2 and "inputSchema" in op2:
                op2["input_schema"] = op2.pop("inputSchema")
            ops.append(op2)
        c2["operations"] = ops
        conns_out.append(c2)
    return {"connections": conns_out}


def store_relay_description(store: Any, relay_link: Any) -> None:
    """The `refresh_relay` the front should pass: fetch the relay's description and store it."""
    store.put_connections("relay", relay_description_for_store(relay_link.describe()))


def _make_handler(routes: ConnectRoutes) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        server_version = "licit"
        sys_version = ""
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return  # never log request lines: the query string carries the code

        def log_error(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send(self, status: int, body: bytes, ctype: str) -> None:
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            for k, v in _SECURITY_HEADERS.items():
                self.send_header(k, v)
            self.send_header("Connection", "close")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)
            self.close_connection = True

        def _json(self, status: int, obj: dict[str, Any]) -> None:
            self._send(status, json.dumps(obj).encode("utf-8"), "application/json")

        def _not_found(self) -> None:
            self._json(404, {"error": "not_found", "message": "Not found."})

        def do_GET(self) -> None:
            path, _, query = self.path.partition("?")
            if path == "/oauth/callback":
                text = routes.finish(query)
                status = 200 if text != PAGE_FAIL else 400
                self._send(status, _page(text), "text/html; charset=utf-8")
                return
            if path == "/oauth/client.json":
                doc = routes.client_document()
                if doc is None:
                    self._not_found()
                else:
                    self._json(200, doc)
                return
            self._not_found()

        def do_POST(self) -> None:
            path = self.path.partition("?")[0]
            if path not in ("/internal/connect", "/internal/disconnect"):
                self._not_found()
                return
            if not routes.console_ok(self.headers.get(CONSOLE_HEADER)):
                self._send(403, b"", "text/plain")
                return
            try:
                length = int(self.headers.get("Content-Length") or "0")
            except ValueError:
                length = -1
            if length <= 0 or length > MAX_BODY:
                self._json(400, {"error": "bad_request", "message": "Send a small JSON body."})
                return
            try:
                body = json.loads(self.rfile.read(length))
            except (ValueError, UnicodeDecodeError):
                body = None
            if path == "/internal/disconnect":
                self._disconnect(body)
                return
            if not isinstance(body, dict) or set(body) - {"person", "target", "name", "private", "admin"}:
                self._json(400, {"error": "bad_request", "message": "Send person, target, name and private."})
                return
            admin = body.get("admin", False)
            if not isinstance(admin, bool):
                self._json(400, {"error": "bad_request", "message": "admin must be true or false."})
                return
            try:
                url = routes.begin(
                    body.get("person"), body.get("target"), body.get("name"),
                    body.get("private", False), admin=admin,
                )
            except ConnectRefused as exc:
                self._json(exc.status, {"error": exc.code, "message": exc.message})
                return
            except Exception:  # noqa: BLE001
                log.warning("connect begin: fault")
                self._json(409, {"error": "relay_unavailable", "message": "The connector service is not answering."})
                return
            self._json(200, {"authorize_url": url})

        def _disconnect(self, body: Any) -> None:
            if not isinstance(body, dict) or set(body) - {"person", "name", "admin"}:
                self._json(400, {"error": "bad_request", "message": "Send person, name and admin."})
                return
            try:
                routes.disconnect(body.get("person"), body.get("name"), body.get("admin", False))
            except ConnectRefused as exc:
                self._json(exc.status, {"error": exc.code, "message": exc.message})
                return
            except Exception:  # noqa: BLE001
                log.warning("disconnect: fault")
                self._json(409, {"error": "relay_unavailable", "message": "The connector service is not answering."})
                return
            self._json(200, {"ok": True})

        def _refuse(self) -> None:
            self._not_found()

        do_PUT = do_DELETE = do_PATCH = do_OPTIONS = _refuse  # noqa: N815

        def do_HEAD(self) -> None:
            self._not_found()

    return Handler


def start(
    cfg: V0Config,
    *,
    store: Any,
    relay_link: Any,
    refresh_relay: Callable[[], Any],
) -> ConnectRoutes:
    """Start the connect routes server on `127.0.0.1:cfg.oauth_port`. Returns its handle."""
    routes = ConnectRoutes(cfg, store=store, relay_link=relay_link, refresh_relay=refresh_relay)
    routes._start()
    return routes


__all__ = [
    "CONSOLE_HEADER", "ConnectRefused", "ConnectRoutes", "relay_description_for_store",
    "start", "store_relay_description",
]
