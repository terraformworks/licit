"""The console's own small database: users, org, invites, sessions, tools.

Inferred · console backend builder, 16 Dec 2026. SQLite at
`<console_data>/console.sqlite`, file mode 0600. Holds no key and no plain token.
"""

from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, Callable

from . import auth

_SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('founder','admin','member')),
    person TEXT NOT NULL UNIQUE,
    pw_salt BLOB NOT NULL,
    pw_hash BLOB NOT NULL,
    created INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS org (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    mode TEXT,
    name TEXT
);
CREATE TABLE IF NOT EXISTS invites (
    id TEXT PRIMARY KEY,
    email TEXT NOT NULL,
    name TEXT,
    token_hash TEXT NOT NULL UNIQUE,
    created INTEGER NOT NULL,
    accepted INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id),
    csrf TEXT NOT NULL,
    expires INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS guesses (
    key TEXT PRIMARY KEY,
    failures INTEGER NOT NULL,
    lockouts INTEGER NOT NULL,
    locked_until INTEGER NOT NULL,
    last INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS tools (
    name TEXT PRIMARY KEY,
    connector TEXT NOT NULL,
    scope TEXT NOT NULL,
    owner TEXT,
    workspace TEXT NOT NULL,
    resources_json TEXT NOT NULL,
    created INTEGER NOT NULL
);
"""

INVITE_SECONDS = 7 * 24 * 3600
# Wrong guesses are forgotten after this long without a new one; until then each new
# lockout lasts twice as long as the one before (see `guess_failed`).
GUESS_MEMORY_SECONDS = 6 * 3600
GUESS_LOCK_BASE_SECONDS = 60
GUESS_LOCK_MAX_SECONDS = 3600


class ConsoleDB:
    def __init__(self, data_dir: str | Path, *, clock: Callable[[], float] = time.time) -> None:
        d = Path(data_dir)
        d.mkdir(parents=True, exist_ok=True, mode=0o700)
        path = d / "console.sqlite"
        if not path.exists():
            os.close(os.open(path, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600))
        os.chmod(path, 0o600)
        self._clock = clock
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(path), check_same_thread=False, isolation_level=None)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA foreign_keys = ON")
        self._conn.executescript(_SCHEMA)
        self._conn.execute("INSERT OR IGNORE INTO org (id, mode, name) VALUES (1, NULL, NULL)")

    @property
    def lock(self) -> threading.RLock:
        return self._lock

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def now(self) -> int:
        return int(self._clock())

    def _q(self, sql: str, args: tuple = ()) -> list[sqlite3.Row]:
        with self._lock:
            return self._conn.execute(sql, args).fetchall()

    def _x(self, sql: str, args: tuple = ()) -> sqlite3.Cursor:
        with self._lock:
            return self._conn.execute(sql, args)

    # ------------------------------------------------------------ users

    def user_count(self) -> int:
        return int(self._q("SELECT COUNT(*) AS n FROM users")[0]["n"])

    def add_user(self, *, email: str, name: str, role: str, person: str, password: str) -> int:
        salt, digest = auth.hash_password(password)
        cur = self._x(
            "INSERT INTO users (email, name, role, person, pw_salt, pw_hash, created)"
            " VALUES (?, ?, ?, ?, ?, ?, ?)",
            (email, name, role, person, salt, digest, self.now()),
        )
        return int(cur.lastrowid)

    def user_by_email(self, email: str) -> dict[str, Any] | None:
        rows = self._q("SELECT * FROM users WHERE email = ?", (email,))
        return dict(rows[0]) if rows else None

    def user_by_id(self, user_id: int) -> dict[str, Any] | None:
        rows = self._q("SELECT * FROM users WHERE id = ?", (user_id,))
        return dict(rows[0]) if rows else None

    def users(self) -> list[dict[str, Any]]:
        return [dict(r) for r in self._q("SELECT id, email, name, role, person, created FROM users ORDER BY id")]

    def user_by_person(self, person: str) -> dict[str, Any] | None:
        rows = self._q("SELECT id, email, name, role, person FROM users WHERE person = ?", (person,))
        return dict(rows[0]) if rows else None

    def person_taken(self, person: str) -> bool:
        return bool(self._q("SELECT 1 FROM users WHERE person = ?", (person,)))

    # ------------------------------------------------------------ org

    def org(self) -> dict[str, Any]:
        r = self._q("SELECT mode, name FROM org WHERE id = 1")[0]
        return {"mode": r["mode"], "name": r["name"]}

    def set_org(self, mode: str, name: str | None) -> None:
        self._x("UPDATE org SET mode = ?, name = ? WHERE id = 1", (mode, name))

    # ------------------------------------------------------------ sessions

    def new_session(self, user_id: int) -> tuple[str, str]:
        token = auth.new_token()
        csrf = auth.new_token()
        self._x(
            "INSERT INTO sessions (token_hash, user_id, csrf, expires) VALUES (?, ?, ?, ?)",
            (auth.sha256_hex(token), user_id, csrf, self.now() + auth.SESSION_SECONDS),
        )
        return token, csrf

    def session(self, token: str) -> tuple[dict[str, Any], str] | None:
        h = auth.sha256_hex(token)
        rows = self._q("SELECT token_hash, user_id, csrf, expires FROM sessions WHERE token_hash = ?", (h,))
        if not rows or not auth.same(rows[0]["token_hash"], h):
            return None
        if int(rows[0]["expires"]) <= self.now():
            self._x("DELETE FROM sessions WHERE token_hash = ?", (h,))
            return None
        user = self.user_by_id(int(rows[0]["user_id"]))
        if user is None:
            return None
        return user, str(rows[0]["csrf"])

    def end_session(self, token: str) -> None:
        self._x("DELETE FROM sessions WHERE token_hash = ?", (auth.sha256_hex(token),))

    def prune_sessions(self) -> None:
        self._x("DELETE FROM sessions WHERE expires <= ?", (self.now(),))

    def end_sessions_for_person(self, person: str) -> int:
        """Sign `person` out everywhere. Returns how many sessions ended."""
        cur = self._x(
            "DELETE FROM sessions WHERE user_id IN (SELECT id FROM users WHERE person = ?)", (person,)
        )
        return int(cur.rowcount or 0)

    # ------------------------------------------------------------ wrong guesses

    def guess_locked(self, key: str) -> int:
        """Seconds until `key` may try again; 0 when it may try now."""
        rows = self._q("SELECT locked_until FROM guesses WHERE key = ?", (key,))
        if not rows:
            return 0
        return max(0, int(rows[0]["locked_until"]) - self.now())

    def guess_failed(self, key: str, limit: int) -> None:
        """Count one wrong guess for `key`. Every `limit` wrong guesses lock it, longer each time."""
        now = self.now()
        with self._lock:
            self._conn.execute(
                "DELETE FROM guesses WHERE last < ? AND locked_until < ?",
                (now - GUESS_MEMORY_SECONDS, now),
            )
            row = self._conn.execute(
                "SELECT failures, lockouts, locked_until FROM guesses WHERE key = ?", (key,)
            ).fetchone()
            failures, lockouts, locked_until = (
                (int(row["failures"]), int(row["lockouts"]), int(row["locked_until"])) if row else (0, 0, 0)
            )
            failures += 1
            if failures >= limit:
                lockouts += 1
                wait = min(GUESS_LOCK_BASE_SECONDS * 2 ** min(lockouts - 1, 20), GUESS_LOCK_MAX_SECONDS)
                locked_until = now + wait
                failures = 0
            self._conn.execute(
                "INSERT OR REPLACE INTO guesses (key, failures, lockouts, locked_until, last)"
                " VALUES (?, ?, ?, ?, ?)",
                (key, failures, lockouts, locked_until, now),
            )

    def guess_clear(self, key: str) -> None:
        self._x("DELETE FROM guesses WHERE key = ?", (key,))

    # ------------------------------------------------------------ invites

    def add_invite(self, email: str, name: str | None) -> tuple[str, str]:
        token = auth.new_token()
        invite_id = auth.new_token()[:16]
        self._x(
            "INSERT INTO invites (id, email, name, token_hash, created) VALUES (?, ?, ?, ?, ?)",
            (invite_id, email, name, auth.sha256_hex(token), self.now()),
        )
        return invite_id, token

    def invite_by_token(self, token: str) -> dict[str, Any] | None:
        """Return an open, unexpired invite for `token`, else None."""
        h = auth.sha256_hex(token)
        rows = self._q("SELECT * FROM invites WHERE token_hash = ?", (h,))
        if not rows or not auth.same(rows[0]["token_hash"], h):
            return None
        inv = dict(rows[0])
        if inv["accepted"] or int(inv["created"]) + INVITE_SECONDS <= self.now():
            return None
        return inv

    def mark_invite_accepted(self, invite_id: str) -> None:
        self._x("UPDATE invites SET accepted = 1 WHERE id = ?", (invite_id,))

    def invites(self) -> list[dict[str, Any]]:
        return [dict(r) for r in self._q("SELECT id, email, created, accepted FROM invites ORDER BY created, id")]

    # ------------------------------------------------------------ tools the console created

    def add_tool(self, *, name: str, connector: str, scope: str, owner: str | None,
                 workspace: str, resources: list[str]) -> None:
        self._x(
            "INSERT OR REPLACE INTO tools (name, connector, scope, owner, workspace, resources_json, created)"
            " VALUES (?, ?, ?, ?, ?, ?, ?)",
            (name, connector, scope, owner, workspace, json.dumps(sorted(resources)), self.now()),
        )

    def tool(self, name: str) -> dict[str, Any] | None:
        rows = self._q("SELECT * FROM tools WHERE name = ?", (name,))
        return _tool_row(rows[0]) if rows else None

    def tools(self) -> list[dict[str, Any]]:
        return [_tool_row(r) for r in self._q("SELECT * FROM tools ORDER BY name")]

    def delete_tool(self, name: str) -> None:
        self._x("DELETE FROM tools WHERE name = ?", (name,))


def _tool_row(r: sqlite3.Row) -> dict[str, Any]:
    d = dict(r)
    d["resources"] = json.loads(d.pop("resources_json"))
    return d
