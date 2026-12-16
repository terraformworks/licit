"""The Licit console server: JSON API, sign-in, static pages and the proxy.

Inferred · console backend builder, 16 Dec 2026. Follows the "Console HTTP API"
table in `licit/V0.md`. Opens `front.sqlite` through `LicitStore` like
`licit/admin.py`; never opens a safe. Never logs bodies, cookies, tokens or
query strings.
"""

from __future__ import annotations

import http.client
import json
import mimetypes
import re
import sqlite3
import sys
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable
from urllib.parse import parse_qs, quote, urlsplit

from connectors.base import Grant

from .. import devices, ports
from ..store import LicitStore, valid_caller_name
from . import auth, mailer, proxy
from .db import ConsoleDB

STATIC_DIR = Path(__file__).resolve().parent / "static"
MAX_BODY = 1024 * 1024
MAX_KEY_VALUE = 16 * 1024
EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,190}\.[^@\s]{1,63}$")
RESERVED_PEOPLE = frozenset({"admin", "unmapped", "control", "all", "licit", "system"})
CONNECTORS = {"github": "GitHub", "linear": "Linear"}
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
       "img-src 'self' data:; font-src 'self'; base-uri 'none'; form-action 'self'; "
       "frame-ancestors 'none'")
SECURITY_HEADERS = (
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    ("Referrer-Policy", "no-referrer"),
)
PLACEHOLDER = b"<!doctype html><title>Licit</title><p>The Licit console pages are not installed yet.</p>\n"


class ApiError(Exception):
    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(code)
        self.status = status
        self.code = code
        self.message = message


def _iso(ts: int | float | None) -> str | None:
    if ts is None:
        return None
    return datetime.fromtimestamp(int(ts), tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _log(msg: str) -> None:
    print(f"licit-console: {msg}", file=sys.stderr, flush=True)


class Console:
    """Everything one console process holds. Shared by all request threads."""

    def __init__(self, cfg, *, static_dir: Path | None = None,
                 clock: Callable[[], float] = time.time, send_mail=None) -> None:
        self.cfg = cfg
        self.clock = clock
        self.static_dir = Path(static_dir) if static_dir is not None else STATIC_DIR
        self.db = ConsoleDB(cfg.console_data, clock=clock)
        self.send_mail = send_mail or mailer.send
        self._store: LicitStore | None = None
        self._store_lock = threading.Lock()
        self.join_lock = threading.Lock()
        self.secure = cfg.public_origin.startswith("https://")

    @property
    def front_db(self) -> Path:
        return Path(self.cfg.front_data) / "front.sqlite"

    def store(self) -> LicitStore:
        with self._store_lock:
            if self._store is None:
                if not self.front_db.exists():
                    raise ApiError(409, "not_ready", "The gateway is still starting. Try again in a moment.")
                self._store = LicitStore(self.front_db, clock=self.clock)
            return self._store

    def close(self) -> None:
        with self._store_lock:
            if self._store is not None:
                self._store.close()
                self._store = None
        self.db.close()

    def front_read(self, sql: str, args: tuple = ()) -> list[sqlite3.Row]:
        """Read-only query on front.sqlite for fields LicitStore does not expose."""
        try:
            conn = sqlite3.connect(f"file:{quote(str(self.front_db))}?mode=ro", uri=True, timeout=2)
        except sqlite3.Error:
            return []
        try:
            conn.row_factory = sqlite3.Row
            return conn.execute(sql, args).fetchall()
        except sqlite3.Error:
            return []
        finally:
            conn.close()


# ---------------------------------------------------------------- request handling


class Handler(BaseHTTPRequestHandler):
    server_version = "licit-console"
    sys_version = ""

    @property
    def console(self) -> Console:
        return self.server.console  # type: ignore[attr-defined]

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return  # never log paths with queries, bodies, cookies or tokens

    def do_GET(self) -> None:
        self._dispatch("GET")

    def do_HEAD(self) -> None:
        self._dispatch("HEAD")

    def do_POST(self) -> None:
        self._dispatch("POST")

    def do_PUT(self) -> None:
        self._dispatch("PUT")

    def do_PATCH(self) -> None:
        self._dispatch("PATCH")

    def do_DELETE(self) -> None:
        self._dispatch("DELETE")

    def do_OPTIONS(self) -> None:
        self._dispatch("OPTIONS")

    # ------------------------------------------------------------ plumbing

    def _send(self, status: int, body: bytes, content_type: str | None,
              headers: list[tuple[str, str]] = (), *, security: bool = True) -> None:
        self.send_response(status)
        if content_type:
            self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        if security:
            for k, v in SECURITY_HEADERS:
                self.send_header(k, v)
            self.send_header("Content-Security-Policy", CSP)
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, status: int, obj: Any, headers: list[tuple[str, str]] = ()) -> None:
        self._send(status, json.dumps(obj).encode("utf-8"), "application/json", headers)

    def _read_body(self) -> bytes:
        if self.headers.get("transfer-encoding"):
            raise ApiError(400, "bad_request", "Send the body with a length.")
        raw = self.headers.get("content-length")
        if not raw:
            return b""
        try:
            n = int(raw)
        except ValueError:
            raise ApiError(400, "bad_request", "Bad content length.") from None
        if n < 0:
            raise ApiError(400, "bad_request", "Bad content length.")
        if n > MAX_BODY:
            raise ApiError(413, "too_large", "That request is too large.")
        return self.rfile.read(n)

    def _dispatch(self, method: str) -> None:
        try:
            split = urlsplit(self.path)
            path = split.path
            if path == "/healthz" and method in ("GET", "HEAD"):
                # Any origin may read this: the public setup page polls it to see a new
                # server come up. It carries no private data.
                self._json(200, {"ok": True}, [("Access-Control-Allow-Origin", "*")])
                return
            cfg = self.console.cfg
            if cfg.mode == "aws":
                got = self.headers.get("x-licit-edge") or ""
                if not cfg.edge_secret or not auth.same(got, cfg.edge_secret):
                    self._send(403, b"", None)
                    return
            upstream = proxy.target_for(cfg, path)
            if upstream is not None:
                self._proxy(method, upstream)
                return
            if path == "/api" or path.startswith("/api/"):
                self._api(method, path, parse_qs(split.query))
                return
            if method not in ("GET", "HEAD"):
                self._json(405, {"error": "method_not_allowed", "message": "That is not allowed here."})
                return
            if path == "/install.sh":
                self._install_sh()
                return
            self._static(path)
        except ApiError as exc:
            self._json(exc.status, {"error": exc.code, "message": exc.message})
        except (BrokenPipeError, ConnectionResetError):
            return
        except Exception as exc:  # never leak details
            _log(f"error {type(exc).__name__}")
            try:
                self._json(500, {"error": "server_error", "message": "Something went wrong."})
            except OSError:
                pass

    def _proxy(self, method: str, upstream: str) -> None:
        try:
            body = self._read_body()
        except ApiError as exc:
            self._send(exc.status, json.dumps({"error": exc.code}).encode(), "application/json")
            return
        try:
            status, back, data = proxy.forward(upstream, method, self.path, self.headers, body)
        except (OSError, Exception):
            self._send(502, b'{"error":"unavailable"}', "application/json", security=False)
            return
        ctype = None
        extra = []
        for k, v in back:
            if k.lower() == "content-type":
                ctype = v
            elif k.lower() != "cache-control":
                extra.append((k, v))
        self._send(status, data, ctype, extra, security=False)

    def _install_sh(self) -> None:
        f = self.console.static_dir / "install.sh"
        if not f.is_file():
            self._json(404, {"error": "not_found", "message": "There is no install script here."})
            return
        self._send(200, f.read_bytes(), "text/x-shellscript; charset=utf-8")

    def _static(self, path: str) -> None:
        root = self.console.static_dir
        if not root.is_dir():
            self._send(200, PLACEHOLDER, "text/html; charset=utf-8")
            return
        rootr = root.resolve()
        target = None
        rel = path.lstrip("/")
        if rel and "\x00" not in rel:
            cand = (rootr / rel).resolve()
            if cand.is_file() and (cand == rootr or rootr in cand.parents):
                target = cand
        if target is None:
            target = rootr / "index.html"
            if not target.is_file():
                self._send(200, PLACEHOLDER, "text/html; charset=utf-8")
                return
        ctype = _content_type(target)
        self._send(200, target.read_bytes(), ctype)

    # ------------------------------------------------------------ API

    def _session(self) -> tuple[dict, str, str] | None:
        token = auth.read_cookie(self.headers.get("cookie"))
        if not token:
            return None
        found = self.console.db.session(token)
        if found is None:
            return None
        user, csrf = found
        return user, csrf, token

    def _api(self, method: str, path: str, query: dict) -> None:
        body: dict = {}
        if method in ("POST", "PUT", "DELETE"):
            raw = self._read_body()
            if raw:
                try:
                    body = json.loads(raw.decode("utf-8"))
                except (ValueError, UnicodeDecodeError):
                    raise ApiError(400, "bad_json", "The request was not valid JSON.") from None
                if not isinstance(body, dict):
                    raise ApiError(400, "bad_json", "The request must be a JSON object.")
        parts = [p for p in path.split("/") if p][1:]  # drop "api"
        api = Api(self, self.console, method, parts, query, body)
        status, obj, headers = api.run()
        self._json(status, obj, headers)


def _content_type(p: Path) -> str:
    ext = p.suffix.lower()
    known = {".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8",
             ".css": "text/css; charset=utf-8", ".json": "application/json",
             ".svg": "image/svg+xml", ".png": "image/png", ".ico": "image/x-icon",
             ".txt": "text/plain; charset=utf-8", ".sh": "text/x-shellscript; charset=utf-8",
             ".woff2": "font/woff2"}
    if ext in known:
        return known[ext]
    guess, _ = mimetypes.guess_type(p.name)
    return guess or "application/octet-stream"


# ---------------------------------------------------------------- the API routes

NO_CSRF = {("claim",), ("login",), ("invites", "accept")}


class Api:
    def __init__(self, handler: Handler, console: Console, method: str, parts: list[str],
                 query: dict, body: dict) -> None:
        self.h = handler
        self.c = console
        self.cfg = console.cfg
        self.db = console.db
        self.method = method
        self.parts = parts
        self.query = query
        self.body = body
        self.headers: list[tuple[str, str]] = []
        sess = handler._session()
        self.user, self.csrf, self.token = (sess if sess else (None, None, None))

    # ------------------------------------------------------------ helpers

    def need_user(self) -> dict:
        if self.user is None:
            raise ApiError(401, "signed_out", "Please sign in.")
        if self.method in ("POST", "PUT", "DELETE") and tuple(self.parts) not in NO_CSRF:
            got = self.h.headers.get("x-licit-csrf") or ""
            if not self.csrf or not auth.same(got, self.csrf):
                raise ApiError(403, "bad_csrf", "Please reload the page and try again.")
        return self.user

    def need_staff(self) -> dict:
        u = self.need_user()
        if u["role"] not in ("founder", "admin"):
            raise ApiError(403, "not_allowed", "Only the founder or an admin can do that.")
        return u

    def is_staff(self) -> bool:
        return self.user is not None and self.user["role"] in ("founder", "admin")

    def s(self, key: str, *, required: bool = True, max_len: int = 200) -> str | None:
        v = self.body.get(key)
        if v is None or (isinstance(v, str) and not v.strip()):
            if required:
                raise ApiError(400, "missing_" + key, f"Please fill in {key}.")
            return None
        if not isinstance(v, str) or len(v) > max_len:
            raise ApiError(400, "bad_" + key, f"That {key} is not valid.")
        return v.strip()

    def email(self) -> str:
        e = self.s("email", max_len=254).lower()
        if not EMAIL_RE.fullmatch(e):
            raise ApiError(400, "bad_email", "That email address does not look right.")
        return e

    def password(self) -> str:
        p = self.body.get("password")
        if not isinstance(p, str) or len(p) < auth.MIN_PASSWORD:
            raise ApiError(400, "weak_password", "Use a password of at least 8 characters.")
        if len(p) > auth.MAX_PASSWORD:
            raise ApiError(400, "bad_password", "That password is too long.")
        return p

    def start_session(self, user_id: int) -> None:
        token, _ = self.db.new_session(user_id)
        self.headers.append(("Set-Cookie", auth.session_cookie(token, secure=self.c.secure)))

    def new_person_name(self, email: str) -> str:
        local = email.split("@", 1)[0].lower()
        base = re.sub(r"[^a-z0-9-]+", "-", local).strip("-")
        base = re.sub(r"^[^a-z]+", "", base)[:24].strip("-") or "person"
        if base in RESERVED_PEOPLE:
            base = base + "-1"
        store = self.c.store()
        name, n = base, 1
        while store.has_person(name) or self.db.person_taken(name) or name in RESERVED_PEOPLE:
            n += 1
            name = f"{base}-{n}"
        return name

    def create_user(self, *, email: str, name: str, role: str, password: str) -> int:
        person = self.new_person_name(email)
        self.c.store().add_person(person)
        user_id = self.db.add_user(email=email, name=name, role=role, person=person, password=password)
        self.grant_shared_tools(person)
        return user_id

    def grant_shared_tools(self, person: str) -> None:
        store = self.c.store()
        for t in self.db.tools():
            if t["scope"] != "shared":
                continue
            try:
                store.set_grant(person, t["name"], Grant(principal=person, provider=t["name"],
                                                         workspace=t["workspace"],
                                                         resources=frozenset(t["resources"])))
            except Exception:
                _log("shared grant skipped")

    def intake(self, method: str, path: str, body: dict | None = None) -> dict:
        try:
            return mailer.call(self.cfg, method, path, body)[1]
        except mailer.IntakeError as exc:
            if exc.status is None:
                raise ApiError(409, "broker_unavailable",
                               "The key store is not reachable right now. Try again soon.") from None
            if exc.status == 404:
                raise ApiError(404, "not_found", "That tool was not found.") from None
            raise ApiError(409, exc.code or "refused", "The key store refused that.") from None

    # ------------------------------------------------------------ dispatch

    def run(self) -> tuple[int, dict, list]:
        m, p = self.method, self.parts
        route = None
        if m == "GET" and p == ["state"]:
            route = self.state
        elif m == "POST" and p == ["claim"]:
            route = self.claim
        elif m == "POST" and p == ["login"]:
            route = self.login
        elif m == "POST" and p == ["logout"]:
            route = self.logout
        elif m == "GET" and p == ["me"]:
            route = self.me
        elif m == "POST" and p == ["org"]:
            route = self.org
        elif m == "GET" and p == ["people"]:
            route = self.people
        elif m == "POST" and p == ["invites"]:
            route = self.invite
        elif m == "GET" and p == ["invites", "check"]:
            route = self.invite_check
        elif m == "POST" and p == ["invites", "accept"]:
            route = self.invite_accept
        elif m == "POST" and len(p) == 3 and p[0] == "people" and p[2] in ("stop", "lift"):
            route = lambda: self.person_gate(p[1], p[2])  # noqa: E731
        elif m == "GET" and p == ["tools"]:
            route = self.tools
        elif m == "POST" and p == ["tools"]:
            route = self.tool_create
        elif m == "POST" and p == ["tools", "connect"]:
            route = self.tool_connect
        elif m == "POST" and len(p) == 3 and p[0] == "tools" and p[2] == "key":
            route = lambda: self.tool_key(p[1])  # noqa: E731
        elif m == "DELETE" and len(p) == 2 and p[0] == "tools":
            route = lambda: self.tool_delete(p[1])  # noqa: E731
        elif m == "GET" and p == ["agents"]:
            route = self.agents
        elif m == "POST" and p == ["pairings", "approve"]:
            route = self.pair_approve
        elif m == "POST" and len(p) == 4 and p[0] == "agents" and p[3] in ("stop", "lift"):
            route = lambda: self.agent_gate(p[1], p[2], p[3])  # noqa: E731
        elif m == "GET" and p == ["activity"]:
            route = self.activity
        elif m == "GET" and p == ["install"]:
            route = self.install
        if route is None:
            raise ApiError(404, "not_found", "There is nothing here.")
        return 200, route(), self.headers

    # ------------------------------------------------------------ sign-in

    def state(self) -> dict:
        return {"claimed": self.db.user_count() > 0, "signed_in": self.user is not None,
                "org_set": self.db.org()["mode"] is not None}

    def claim(self) -> dict:
        token = self.body.get("token")
        expected = self.cfg.owner_token_sha256
        if (not isinstance(token, str) or not token or len(token) > 512 or not expected
                or not auth.same(auth.sha256_hex(token), expected.lower())):
            raise ApiError(403, "bad_token", "This owner link is not valid.")
        email = self.email()
        name = self.s("name", max_len=120)
        password = self.password()
        with self.c.join_lock:
            if self.db.user_count() > 0:
                raise ApiError(409, "already_claimed", "This Licit already has an owner. Sign in instead.")
            user_id = self.create_user(email=email, name=name, role="founder", password=password)
        self.start_session(user_id)
        return {"ok": True}

    def login(self) -> dict:
        email = (self.body.get("email") or "")
        password = self.body.get("password")
        if not isinstance(email, str) or not isinstance(password, str) or len(password) > auth.MAX_PASSWORD:
            raise ApiError(400, "bad_request", "Enter your email and password.")
        user = self.db.user_by_email(email.strip().lower())
        if user is None:
            auth.hash_password(password)  # same time either way
            raise ApiError(401, "bad_login", "That email and password do not match.")
        if not auth.verify_password(password, user["pw_salt"], user["pw_hash"]):
            raise ApiError(401, "bad_login", "That email and password do not match.")
        self.db.prune_sessions()
        self.start_session(int(user["id"]))
        return {"ok": True}

    def logout(self) -> dict:
        self.need_user()
        self.db.end_session(self.token)
        self.headers.append(("Set-Cookie", auth.clear_cookie(secure=self.c.secure)))
        return {"ok": True}

    def me(self) -> dict:
        u = self.need_user()
        return {"email": u["email"], "name": u["name"], "role": u["role"], "person": u["person"],
                "csrf": self.csrf, "org": self.db.org()}

    def org(self) -> dict:
        self.need_staff()
        mode = self.body.get("mode")
        if mode not in ("individual", "team"):
            raise ApiError(400, "bad_mode", "Choose just me or a team.")
        founder = self.body.get("founder")
        if mode == "team" and founder is not True:
            raise ApiError(403, "not_founder", "Ask your founder for an invite link.")
        name = self.s("name", required=False, max_len=120)
        self.db.set_org(mode, name)
        return {"ok": True}

    # ------------------------------------------------------------ people and invites

    def people(self) -> dict:
        self.need_user()
        store = self.c.store()
        active = {p["name"]: p["active"] for p in store.list_people()}
        counts: dict[str, int] = {}
        for c in store.list_callers():
            counts[c["person"]] = counts.get(c["person"], 0) + 1
        people = [
            {"person": u["person"], "email": u["email"], "name": u["name"], "role": u["role"],
             "state": "active" if active.get(u["person"], True) else "stopped",
             "agents": counts.get(u["person"], 0)}
            for u in self.db.users()
        ]
        invites = []
        if self.is_staff():
            invites = [{"id": i["id"], "email": i["email"], "created": _iso(i["created"]),
                        "accepted": bool(i["accepted"])} for i in self.db.invites()]
        return {"people": people, "invites": invites}

    def invite(self) -> dict:
        self.need_staff()
        email = self.email()
        name = self.s("name", required=False, max_len=120)
        if self.db.user_by_email(email) is not None:
            raise ApiError(409, "already_member", "That person is already here.")
        _, token = self.db.add_invite(email, name)
        url = self.cfg.public_origin.rstrip("/") + "/#/join?token=" + token
        org = self.db.org()["name"] or "Licit"
        inviter = self.user["name"]
        text = (f"{inviter} invited you to join {org} on Licit.\n\n"
                f"Open this link to set your password:\n{url}\n\n"
                "The link works once and lasts 7 days.\n")
        try:
            emailed = bool(self.c.send_mail(self.cfg, email, f"Join {org} on Licit", text))
        except Exception:
            emailed = False
        return {"invite_url": url, "emailed": emailed}

    def _query_token(self) -> str:
        vals = self.query.get("token") or [""]
        return vals[0]

    def invite_check(self) -> dict:
        token = self._query_token()
        inv = self.db.invite_by_token(token) if token and len(token) <= 512 else None
        if inv is None:
            return {"valid": False, "email": None, "org": None}
        return {"valid": True, "email": inv["email"], "org": self.db.org()["name"]}

    def invite_accept(self) -> dict:
        token = self.body.get("token")
        if not isinstance(token, str) or not token or len(token) > 512:
            raise ApiError(400, "bad_token", "This invite link is not valid.")
        name = self.s("name", max_len=120)
        password = self.password()
        with self.c.join_lock:
            inv = self.db.invite_by_token(token)
            if inv is None:
                raise ApiError(404, "bad_invite", "This invite link is not valid or has been used.")
            if self.db.user_by_email(inv["email"]) is not None:
                raise ApiError(409, "already_member", "You already have an account. Sign in instead.")
            user_id = self.create_user(email=inv["email"], name=name, role="member", password=password)
            self.db.mark_invite_accepted(inv["id"])
        self.start_session(user_id)
        return {"ok": True}

    def person_gate(self, person: str, action: str) -> dict:
        self.need_staff()
        if not ports.valid_person(person) or not self.c.store().has_person(person):
            raise ApiError(404, "not_found", "That person was not found.")
        if action == "stop":
            self.c.store().stop_person(person)
        else:
            self.c.store().lift_person(person)
        return {"ok": True}

    # ------------------------------------------------------------ tools

    def _slots(self) -> dict[str, bool] | None:
        try:
            reply = mailer.call(self.cfg, "GET", "/slots")[1]
        except mailer.IntakeError:
            return None
        out = {}
        for s in reply.get("slots") or []:
            if isinstance(s, dict) and isinstance(s.get("name"), str):
                out[s["name"]] = s.get("set") is True
        return out

    def _known_tool(self, name: str) -> dict | None:
        """Return `{"name","connector","owner","kind"}` for a tool this user may see."""
        me = self.user["person"]
        for c in self.c.store().connections_visible_to(me):
            if c["name"] == name:
                return {"name": name, "connector": c["connector"], "owner": c["owner"],
                        "kind": "mcp" if c["engine"] == "relay" else "connector"}
        t = self.db.tool(name)
        if t is not None and (t["owner"] is None or t["owner"] == me):
            return {"name": name, "connector": t["connector"], "owner": t["owner"], "kind": "connector"}
        return None

    def _may_manage(self, tool: dict) -> bool:
        if tool["owner"] is not None:
            return tool["owner"] == self.user["person"]
        return self.is_staff()

    def tools(self) -> dict:
        u = self.need_user()
        me = u["person"]
        store = self.c.store()
        rows: dict[str, dict] = {}
        conns = list(store.connections_visible_to(me))
        if self.is_staff():
            conns += store.admin_connections_summary()["connections"]
        for c in conns:
            rows[c["name"]] = {"name": c["name"],
                               "kind": "mcp" if c["engine"] == "relay" else "connector",
                               "connector": c["connector"], "owner": c["owner"],
                               "slot_set": c["slot_set"], "commands": len(c["operations"])}
        for t in self.db.tools():
            if t["name"] in rows or (t["owner"] is not None and t["owner"] != me):
                continue
            rows[t["name"]] = {"name": t["name"], "kind": "connector", "connector": t["connector"],
                               "owner": t["owner"], "slot_set": False, "commands": 0}
        slots = self._slots()
        tools = []
        for name in sorted(rows):
            r = rows[name]
            key_set = slots.get(name, r["slot_set"]) if slots is not None else r["slot_set"]
            tools.append({"name": name, "kind": r["kind"], "connector": r["connector"],
                          "scope": "private" if r["owner"] else "shared", "owner": r["owner"],
                          "key_set": bool(key_set), "commands": r["commands"], "held": 0,
                          "granted": store.grant(me, name) is not None})
        available = [{"connector": k, "label": v, "needs": "key"} for k, v in CONNECTORS.items()]
        available.append({"connector": "mcp", "label": "Another MCP server", "needs": "oauth"})
        return {"tools": tools, "available": available}

    def tool_create(self) -> dict:
        u = self.need_user()
        connector = self.body.get("connector")
        if connector not in CONNECTORS:
            raise ApiError(400, "bad_connector", "Choose GitHub or Linear.")
        name = self.s("name", max_len=32)
        if not ports.valid_connection_name(name):
            raise ApiError(400, "bad_name", "Use a short lowercase name: letters and digits, starting with a letter.")
        scope = self.body.get("scope")
        if scope not in ("shared", "private"):
            raise ApiError(400, "bad_scope", "Choose shared or private.")
        if scope == "shared" and not self.is_staff():
            raise ApiError(403, "not_allowed", "Only the founder or an admin can add a shared tool.")
        workspace = self.s("workspace", max_len=200)
        resources = self.body.get("resources")
        if (not isinstance(resources, list) or not resources or len(resources) > 100
                or not all(isinstance(r, str) and r.strip() and len(r) <= 200 for r in resources)):
            raise ApiError(400, "bad_resources", "List at least one repository or team.")
        resources = sorted({r.strip() for r in resources})
        store = self.c.store()
        if self.db.tool(name) is not None or store.engine_for_connection(name) is not None:
            raise ApiError(409, "name_taken", "A tool with that name already exists.")
        owner = u["person"] if scope == "private" else None
        self.intake("POST", "/connections", {"name": name, "connector": connector, "owner": owner, "scope": scope})
        self.db.add_tool(name=name, connector=connector, scope=scope, owner=owner,
                         workspace=workspace, resources=resources)
        targets = [owner] if owner else [p["name"] for p in store.list_people()]
        for person in targets:
            store.set_grant(person, name, Grant(principal=person, provider=name, workspace=workspace,
                                                resources=frozenset(resources)))
        return {"ok": True}

    def tool_key(self, name: str) -> dict:
        self.need_user()
        tool = self._known_tool(name)
        if tool is None:
            raise ApiError(404, "not_found", "That tool was not found.")
        if not self._may_manage(tool):
            raise ApiError(403, "not_allowed", "Only the founder or an admin can set this key.")
        value = self.body.get("value")
        if not isinstance(value, str) or not value.strip() or len(value) > MAX_KEY_VALUE:
            raise ApiError(400, "bad_value", "Paste the key.")
        self.intake("PUT", mailer.slot_path(name), {"value": value.strip(), "owner": tool["owner"]})
        return {"ok": True}

    def tool_delete(self, name: str) -> dict:
        self.need_user()
        tool = self._known_tool(name)
        if tool is None:
            raise ApiError(404, "not_found", "That tool was not found.")
        if not self._may_manage(tool):
            raise ApiError(403, "not_allowed", "Only the founder or an admin can remove this tool.")
        self.intake("DELETE", "/connections/" + quote(name, safe=""))
        store = self.c.store()
        for p in store.list_people():
            try:
                store.revoke_grant(p["name"], name)
            except Exception:
                _log("grant revoke skipped")
        self.db.delete_tool(name)
        return {"ok": True}

    def tool_connect(self) -> dict:
        u = self.need_user()
        target = self.s("target", max_len=500)
        name = self.s("name", max_len=32)
        if not ports.valid_connection_name(name):
            raise ApiError(400, "bad_name", "Use a short lowercase name: letters and digits, starting with a letter.")
        scope = self.body.get("scope", "private")
        if scope not in ("shared", "private"):
            raise ApiError(400, "bad_scope", "Choose shared or private.")
        if scope == "shared" and not self.is_staff():
            raise ApiError(403, "not_allowed", "Only the founder or an admin can add a shared tool.")
        unavailable = ApiError(409, "relay_unavailable", "Connecting MCP servers is not turned on here yet.")
        if not self.cfg.relay_enabled:
            raise unavailable
        try:
            token = Path(self.cfg.console_token_file).read_text(encoding="utf-8").strip()
        except OSError:
            raise unavailable from None
        payload = json.dumps({"person": u["person"], "target": target, "name": name,
                              "private": scope == "private"}).encode()
        conn = http.client.HTTPConnection("127.0.0.1", self.cfg.oauth_port, timeout=10)
        try:
            conn.request("POST", "/internal/connect", body=payload,
                         headers={"content-type": "application/json", "x-licit-console": token})
            resp = conn.getresponse()
            raw = resp.read(64 * 1024)
            status = resp.status
        except (OSError, http.client.HTTPException):
            raise unavailable from None
        finally:
            conn.close()
        try:
            reply = json.loads(raw.decode("utf-8")) if raw else {}
        except (ValueError, UnicodeDecodeError):
            reply = {}
        if not isinstance(reply, dict):
            reply = {}
        url = reply.get("authorize_url")
        if 200 <= status < 300 and isinstance(url, str) and url.startswith(("https://", "http://127.0.0.1", "http://localhost")):
            return {"authorize_url": url}
        code = reply.get("error") if isinstance(reply.get("error"), str) else "connect_failed"
        raise ApiError(400, code[:40], "That server could not be connected.")

    # ------------------------------------------------------------ agents

    def agents(self) -> dict:
        u = self.need_user()
        store = self.c.store()
        callers = store.list_callers() if self.is_staff() else store.list_callers(person=u["person"])
        created = {(r["person"], r["name"]): int(r["created_at"])
                   for r in self.c.front_read("SELECT person, name, created_at FROM callers")}
        seen = {(r["person"], r["caller"]): int(r["t"])
                for r in self.c.front_read(
                    "SELECT person, caller, MAX(time_s) AS t FROM receipts"
                    " WHERE caller IS NOT NULL GROUP BY person, caller")}
        agents = [{"person": c["person"], "name": c["caller"],
                   "state": "active" if c["effective_active"] else "stopped",
                   "created": _iso(created.get((c["person"], c["caller"]))),
                   "last_seen": _iso(seen.get((c["person"], c["caller"])))}
                  for c in callers]
        pending = [{"label": p["label"], "created": _iso(p["created_at"]), "expires": _iso(p["expires_at"])}
                   for p in store.list_pending_pairings(now=max(1, int(self.c.clock())))]
        return {"agents": agents, "pending": pending}

    def pair_approve(self) -> dict:
        u = self.need_user()
        code = self.s("code", max_len=32)
        name = self.s("name", max_len=63)
        if not valid_caller_name(name):
            raise ApiError(400, "bad_name", "Use letters, digits, dots, dashes or underscores for the name.")
        try:
            devices.approve(self.c.store(), code, u["person"], name, clock=self.c.clock)
        except devices.PairingLocked:
            raise ApiError(409, "locked", "Too many wrong codes. Wait a few minutes and try again.") from None
        except devices.PairingInvalidCode:
            raise ApiError(400, "bad_code", "That code is wrong or has expired.") from None
        except ValueError as exc:
            if "caller already exists" in str(exc):
                raise ApiError(409, "name_taken", "You already have an agent with that name.") from None
            raise ApiError(400, "bad_request", "That agent name is not valid.") from None
        return {"ok": True}

    def agent_gate(self, person: str, name: str, action: str) -> dict:
        u = self.need_user()
        if person != u["person"] and not self.is_staff():
            raise ApiError(403, "not_allowed", "You can only stop your own agents.")
        store = self.c.store()
        if not any(c["caller"] == name for c in store.list_callers(person=person)):
            raise ApiError(404, "not_found", "That agent was not found.")
        if action == "stop":
            store.stop_caller(person, name)
        else:
            store.lift_caller(person, name)
        return {"ok": True}

    # ------------------------------------------------------------ activity and install

    def activity(self) -> dict:
        u = self.need_user()
        try:
            limit = int((self.query.get("limit") or ["50"])[0])
        except ValueError:
            limit = 50
        limit = max(1, min(limit, 500))
        store = self.c.store()
        rows = {r["id"]: r for r in store.receipts(last=limit, person=u["person"])}
        if self.is_staff():
            for r in store.admin_receipts_summary(last=limit)["receipts"]:
                rows.setdefault(r["id"], r)
        ordered = [rows[k] for k in sorted(rows, reverse=True)[:limit]]
        items = []
        for r in ordered:
            if r["connection"] and r["operation"]:
                command = f"{r['connection']} {r['operation']}"
            else:
                command = r["connection"] or r["method"]
            outcome = r["outcome"] if not r["reason"] else f"{r['outcome']} ({r['reason']})"
            items.append({"time": _iso(r["time"]), "person": r["person"], "agent": r["caller"],
                          "command": command, "outcome": outcome})
        return {"items": items}

    def install(self) -> dict:
        self.need_user()
        origin = self.cfg.public_origin.rstrip("/")
        return {"origin": origin, "login_command": f"licit login --url {origin}",
                "mcp_add_command": "claude mcp add licit -- licit mcp",
                "install_command": f"curl -fsSL {origin}/install.sh | sh -s -- {origin}"}


# ---------------------------------------------------------------- server


class ConsoleServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, console: Console, addr: tuple[str, int]) -> None:
        self.console = console
        super().__init__(addr, Handler)


def make_server(cfg, **kw) -> ConsoleServer:
    return ConsoleServer(Console(cfg, **kw), (cfg.console_bind, cfg.console_port))
