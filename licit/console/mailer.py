"""The intake client and email sending for the Licit console.

Inferred · console backend builder, 16 Dec 2026. Every call carries header
`x-licit-intake` from `cfg.intake_token_file`, has a 2-second timeout and never
logs a value. `send()` emails through intake `POST /system/email`; the console
never holds the mail key.
"""

from __future__ import annotations

import http.client
import json
from pathlib import Path
from urllib.parse import quote

TIMEOUT_S = 2.0


class IntakeError(Exception):
    """Intake could not be reached or refused. Never carries a value."""

    def __init__(self, status: int | None, code: str = "unavailable") -> None:
        super().__init__(code)
        self.status = status
        self.code = code


def _token(cfg) -> str:
    try:
        return Path(cfg.intake_token_file).read_text(encoding="utf-8").strip()
    except OSError:
        raise IntakeError(None, "no_intake_token") from None


def call(cfg, method: str, path: str, body: dict | None = None) -> tuple[int, dict]:
    """Call intake; return `(status, json)` for a 2xx reply, else raise IntakeError."""
    headers = {"x-licit-intake": _token(cfg), "accept": "application/json"}
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["content-type"] = "application/json"
    conn = http.client.HTTPConnection("127.0.0.1", cfg.intake_port, timeout=TIMEOUT_S)
    try:
        conn.request(method, path, body=data, headers=headers)
        resp = conn.getresponse()
        raw = resp.read(1024 * 1024)
        status = resp.status
    except (OSError, http.client.HTTPException):
        raise IntakeError(None) from None
    finally:
        conn.close()
    try:
        reply = json.loads(raw.decode("utf-8")) if raw else {}
    except (ValueError, UnicodeDecodeError):
        reply = {}
    if not 200 <= status < 300:
        code = reply.get("error") if isinstance(reply, dict) and isinstance(reply.get("error"), str) else "refused"
        raise IntakeError(status, code[:40])
    return status, reply if isinstance(reply, dict) else {}


def slot_path(name: str) -> str:
    return "/slots/" + quote(name, safe="")


def send(cfg, to: str, subject: str, text: str) -> bool:
    try:
        _, reply = call(cfg, "POST", "/system/email", {"to": to, "subject": subject, "text": text})
    except IntakeError:
        return False
    return reply.get("sent") is True
