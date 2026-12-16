"""Intake: the broker-side loopback API the console uses to add tools and keys.

Inferred · Licit serve builder (Claude Opus 5.5), 16 Dec 2026. Contract in `licit/V0.md`
("Intake API"). Runs inside the broker process, on 127.0.0.1 only.

- Every request needs header `x-licit-intake` equal to the intake token (constant-time compare).
- A connection's slot has the same name as the connection (connection names match the slot
  pattern and never contain "-"). System slots are `system-<word>`.
- `POST /system/email` sends through Resend with the key in slot `system-resend`.
- `POST /connections` needs `workspace` and `resources`: they become the connection's ceiling,
  which the broker enforces on every frame. Private names carry their owner's tag.
- A slot can be written only for a registered connection or a system slot.
- Never logs, echoes or returns a key value.
"""

from __future__ import annotations

import hmac
import json
import re
import threading
import urllib.error
import urllib.request
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from connectors.base import Unavailable

from .broker import DEFAULT_FACTORIES
from .connections import ConnectionRegistry
from .ports import (
    CANARY_SLOT,
    Connection,
    belongs_to,
    valid_connection_name,
    valid_person,
    valid_shared_name,
    valid_slot,
)

INTAKE_HEADER = "x-licit-intake"
MAX_BODY_BYTES = 64 * 1024
RESEND_URL = "https://api.resend.com/emails"
DEFAULT_MAIL_FROM = "Licit <onboarding@resend.dev>"
MAIL_KEY_SLOT = "system-resend"
MAIL_FROM_SLOT = "system-mail-from"
SYSTEM_SLOTS = frozenset({MAIL_KEY_SLOT, MAIL_FROM_SLOT})
MAX_CEILING_RESOURCES = 100
MAX_CEILING_TEXT = 200
_EMAIL_RE = re.compile(r"^[^@\s<>,;\"']{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,}$")

# transport(url, headers, body) -> HTTP status. Tests pass a fake; the default uses urllib.
MailTransport = Callable[[str, dict[str, str], bytes], int]


def slot_for_connection(name: str) -> str:
    """A broker connection's slot is its own name."""
    if not valid_connection_name(name):
        raise ValueError("bad connection name")
    return name


def urllib_transport(url: str, headers: dict[str, str], body: bytes) -> int:
    req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:  # noqa: S310 - fixed https URL
            return int(resp.status)
    except urllib.error.HTTPError as exc:
        return int(exc.code)


def _ceiling(workspace: Any, resources: Any) -> tuple[str, frozenset[str]]:
    """Check the limits typed when the tool was added. Both are required."""
    if (
        not isinstance(workspace, str)
        or not workspace.strip()
        or len(workspace) > MAX_CEILING_TEXT
        or workspace != workspace.strip()
    ):
        raise _ApiError(400, "bad_workspace", "Give the workspace this tool is limited to.")
    if (
        not isinstance(resources, list)
        or not resources
        or len(resources) > MAX_CEILING_RESOURCES
        or not all(
            isinstance(r, str) and r.strip() and r == r.strip() and len(r) <= MAX_CEILING_TEXT
            for r in resources
        )
        or len(set(resources)) != len(resources)
    ):
        raise _ApiError(400, "bad_resources", "List the repositories or teams this tool is limited to.")
    return workspace, frozenset(resources)


class _ApiError(Exception):
    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(code)
        self.status = status
        self.code = code
        self.message = message


class Intake:
    """The intake logic, separate from HTTP so tests can call it directly."""

    def __init__(
        self,
        *,
        registry: ConnectionRegistry,
        safe: Any,
        writer: Any,
        token: str,
        mail_transport: MailTransport | None = None,
    ) -> None:
        if not isinstance(token, str) or len(token) < 16:
            raise ValueError("intake token is missing or too short")
        self._registry = registry
        self._safe = safe
        self._writer = writer
        self._token = token.encode("utf-8")
        self._mail = mail_transport or urllib_transport
        self._lock = threading.Lock()

    def __repr__(self) -> str:
        return "Intake()"

    def token_ok(self, presented: str | None) -> bool:
        if not isinstance(presented, str):
            return False
        return hmac.compare_digest(presented.encode("utf-8", "replace"), self._token)

    # ----------------------------------------------------------------- actions

    def add_connection(self, body: Any) -> dict[str, Any]:
        if not isinstance(body, dict):
            raise _ApiError(400, "bad_request", "Send a JSON object.")
        name = body.get("name")
        connector = body.get("connector")
        owner = body.get("owner")
        scope = body.get("scope")
        if not valid_connection_name(name):
            raise _ApiError(400, "bad_name", "Use lowercase letters and digits, starting with a letter.")
        if connector not in DEFAULT_FACTORIES:
            raise _ApiError(400, "bad_connector", "That tool type is not supported.")
        if scope not in ("shared", "private"):
            raise _ApiError(400, "bad_scope", "Scope must be shared or private.")
        if scope == "private":
            if not valid_person(owner):
                raise _ApiError(400, "bad_owner", "A private tool needs its owner.")
            # A private connection's name carries its owner's tag (`ports.private_connection_id`),
            # so two people's private tools can never collide or reveal each other.
            if not belongs_to(name, owner):
                raise _ApiError(400, "bad_name", "A private tool's name must carry its owner's tag.")
        else:
            owner = None
            if not valid_shared_name(name):
                raise _ApiError(400, "bad_name", "That name is kept for private tools.")
        workspace, resources = _ceiling(body.get("workspace"), body.get("resources"))
        # The ceiling is what the broker enforces on every frame, whatever the front signs:
        # a grant outside this workspace or these resources is refused (`Connection.within_ceiling`).
        conn = Connection(
            name=name, connector=connector, slot=slot_for_connection(name), owner=owner,
            workspace=workspace, allowed_resources=resources,
        )
        with self._lock:
            if self._registry.get(name) is not None:
                raise _ApiError(409, "exists", "A tool with that name already exists.")
            try:
                self._registry.add(conn)
            except ValueError:
                raise _ApiError(409, "exists", "A tool with that name already exists.") from None
        return {"ok": True}

    def remove_connection(self, name: str) -> dict[str, Any]:
        with self._lock:
            conn = self._registry.get(name)
            if conn is None:
                raise _ApiError(404, "not_found", "No tool with that name.")
            self._registry.remove(name)
            self._writer.delete(conn.slot)
        return {"ok": True}

    def put_slot(self, name: str, body: Any) -> dict[str, Any]:
        if not valid_slot(name) or name == CANARY_SLOT:
            raise _ApiError(400, "bad_slot", "That slot name is not allowed.")
        if not isinstance(body, dict) or set(body) - {"value", "owner"}:
            raise _ApiError(400, "bad_request", "Send value and owner only.")
        value = body.get("value")
        owner = body.get("owner")
        if owner is not None and not valid_person(owner):
            raise _ApiError(400, "bad_owner", "That owner is not valid.")
        if not isinstance(value, str) or not value:
            raise _ApiError(400, "bad_value", "The key is empty or not text.")
        try:
            # Under the same lock as add and remove, so a key can't land in a slot whose
            # connection is being deleted. Only a registered connection's slot or a
            # system slot may be written: no orphan keys.
            with self._lock:
                if name in SYSTEM_SLOTS:
                    if owner is not None:
                        raise _ApiError(400, "bad_owner", "A system slot has no owner.")
                else:
                    conn = next((c for c in self._registry.all() if c.slot == name), None)
                    if conn is None:
                        raise _ApiError(404, "not_found", "No tool with that name.")
                    if conn.owner != owner:
                        raise _ApiError(409, "owner_mismatch", "The owner does not match the tool.")
                try:
                    self._writer.put(name, value, owner=owner)
                except ValueError:
                    raise _ApiError(
                        400, "bad_value", "That key could not be saved. Check it and try again."
                    ) from None
        finally:
            del value
        return {"ok": True}

    def list_slots(self) -> dict[str, Any]:
        states: dict[str, bool] = {}
        for state in self._safe.list_slots():
            if state.slot != CANARY_SLOT:
                states[state.slot] = bool(state.is_set)
        for conn in self._registry.all():
            states.setdefault(conn.slot, False)
        return {"slots": [{"name": n, "set": states[n]} for n in sorted(states)]}

    def send_email(self, body: Any) -> dict[str, Any]:
        if not isinstance(body, dict):
            raise _ApiError(400, "bad_request", "Send a JSON object.")
        to, subject, text = body.get("to"), body.get("subject"), body.get("text")
        if not isinstance(to, str) or not _EMAIL_RE.fullmatch(to):
            raise _ApiError(400, "bad_email", "That email address is not valid.")
        if not isinstance(subject, str) or not subject.strip() or len(subject) > 200 or "\n" in subject or "\r" in subject:
            raise _ApiError(400, "bad_subject", "The subject must be one short line.")
        if not isinstance(text, str) or not text or len(text) > 20_000:
            raise _ApiError(400, "bad_text", "The message is empty or too long.")
        try:
            if not self._safe.describe(MAIL_KEY_SLOT).is_set:
                return {"sent": False, "reason": "no_mail_key"}
            key = self._safe.read(MAIL_KEY_SLOT)
        except (Unavailable, Exception):  # noqa: BLE001 - a bad slot means no key
            return {"sent": False, "reason": "no_mail_key"}
        sender = DEFAULT_MAIL_FROM
        try:
            if self._safe.describe(MAIL_FROM_SLOT).is_set:
                sender = self._safe.read(MAIL_FROM_SLOT)
        except Exception:  # noqa: BLE001 - fall back to the default sender
            sender = DEFAULT_MAIL_FROM
        payload = json.dumps(
            {"from": sender, "to": [to], "subject": subject, "text": text}
        ).encode("utf-8")
        headers = {
            "Authorization": f"Bearer {key}",
            "Content-Type": "application/json",
            "User-Agent": "licit-intake",
        }
        del key
        try:
            status = self._mail(RESEND_URL, headers, payload)
        except Exception:  # noqa: BLE001 - never surface transport detail
            return {"sent": False, "reason": "send_failed"}
        finally:
            headers.clear()
        if isinstance(status, int) and 200 <= status < 300:
            return {"sent": True, "reason": None}
        return {"sent": False, "reason": "send_failed"}

    # ----------------------------------------------------------------- routing

    def dispatch(self, method: str, path: str, body: Any) -> tuple[int, dict[str, Any]]:
        try:
            if method == "POST" and path == "/connections":
                return 200, self.add_connection(body)
            if method == "DELETE" and path.startswith("/connections/"):
                return 200, self.remove_connection(path[len("/connections/"):])
            if method == "PUT" and path.startswith("/slots/"):
                return 200, self.put_slot(path[len("/slots/"):], body)
            if method == "GET" and path == "/slots":
                return 200, self.list_slots()
            if method == "POST" and path == "/system/email":
                return 200, self.send_email(body)
            return 404, {"error": "not_found", "message": "Not found."}
        except _ApiError as exc:
            return exc.status, {"error": exc.code, "message": exc.message}
        except Exception:  # noqa: BLE001 - never leak detail
            return 500, {"error": "internal", "message": "Something went wrong."}


class _QuietServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def handle_error(self, request: Any, client_address: Any) -> None:
        return


class IntakeServer:
    """HTTP wrapper for `Intake` on a loopback address."""

    def __init__(self, intake: Intake, *, bind: tuple[str, int] = ("127.0.0.1", 0)) -> None:
        if bind[0] not in ("127.0.0.1", "::1", "localhost"):
            raise ValueError("intake must bind to loopback")
        self._intake = intake
        self._bind = bind
        self._httpd: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def address(self) -> tuple[str, int]:
        if self._httpd is None:
            raise RuntimeError("server is not running")
        host, port = self._httpd.server_address[:2]
        return str(host), int(port)

    def start(self) -> None:
        intake = self._intake

        class Handler(BaseHTTPRequestHandler):
            server_version = "licit-intake"
            sys_version = ""

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _send(self, status: int, obj: dict[str, Any]) -> None:
                data = json.dumps(obj, separators=(",", ":")).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(data)

            def _handle(self, method: str) -> None:
                path = self.path.split("?", 1)[0]
                if method == "GET" and path == "/healthz":
                    self._send(200, {"ok": True})
                    return
                tokens = self.headers.get_all(INTAKE_HEADER) or []
                if len(tokens) != 1 or not intake.token_ok(tokens[0]):
                    self._send(403, {"error": "forbidden", "message": "Not allowed."})
                    return
                body: Any = None
                if method in ("POST", "PUT"):
                    try:
                        length = int(self.headers.get("Content-Length") or "0")
                    except ValueError:
                        length = -1
                    if length < 0 or length > MAX_BODY_BYTES:
                        self._send(400, {"error": "bad_request", "message": "Body too large."})
                        return
                    raw = self.rfile.read(length) if length else b""
                    try:
                        body = json.loads(raw.decode("utf-8")) if raw else None
                    except (UnicodeDecodeError, ValueError):
                        self._send(400, {"error": "bad_request", "message": "Send JSON."})
                        return
                    finally:
                        del raw
                status, reply = intake.dispatch(method, path, body)
                body = None
                self._send(status, reply)

            def do_GET(self) -> None:  # noqa: N802
                self._handle("GET")

            def do_POST(self) -> None:  # noqa: N802
                self._handle("POST")

            def do_PUT(self) -> None:  # noqa: N802
                self._handle("PUT")

            def do_DELETE(self) -> None:  # noqa: N802
                self._handle("DELETE")

        self._httpd = _QuietServer(self._bind, Handler)
        self._thread = threading.Thread(
            target=self._httpd.serve_forever, kwargs={"poll_interval": 0.1},
            name="licit-intake", daemon=True,
        )
        self._thread.start()

    def stop(self) -> None:
        httpd, self._httpd = self._httpd, None
        if httpd is not None:
            httpd.shutdown()
            if self._thread is not None:
                self._thread.join(timeout=5.0)
            httpd.server_close()

