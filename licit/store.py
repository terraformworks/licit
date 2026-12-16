"""Direct SQLite control store for the Licit front process.

Inferred · Builder C1, 16 Dec 2026 (revised after design review and v0 review F-03, F-04, F-12).

Implements `core.control.ControlStore` directly over one 0600 SQLite file
(`front.sqlite`) using `BEGIN IMMEDIATE` transactions for `resolve`, `gates`,
`grant`, `admit`, `release`, `abort`, `stop`, and `lift`. Gate generations,
grant versions, pending admissions, device nonces, pairings (with per-person
lockout and global ceiling), cached connections, and bounded append-only masked
receipts (with immutable private-receipt flags) are all persisted in SQLite.
One `RateLimiter` instance stays alive across requests.
"""

from __future__ import annotations

import copy
import json
import os
import re
import sqlite3
import stat
import threading
import time
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Self
from uuid import uuid4

from connectors.base import Denied, Grant, Invalid, Operation, Unavailable
from core.control import (
    ALLOWED_OUTCOMES,
    ALLOWED_REASONS,
    DEFAULT_RATE_LIMIT_REQUESTS,
    DEFAULT_RATE_LIMIT_WINDOW_S,
    AdmittedOp,
    GateSnapshot,
    RateLimiter,
    sanitize_method,
)
from core.mcp import StaticCatalogEntry

from . import ports, signing, wire

CALLER_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,62}$")
_ENGINE_NAME_RE = re.compile(r"^[a-z][a-z0-9_-]{0,62}$")
_REF_RE = re.compile(r"^[0-9a-f]{32}$")
RESERVED_PERSON_NAMES = frozenset({"admin", "unmapped", "all", "control"})

DEFAULT_MAX_REFUSALS_PER_MINUTE = 600
DEFAULT_MAX_RECEIPT_ROWS = 200_000
DEFAULT_MAX_GLOBAL_PAIR_FAILURES = 25
PENDING_OP_RETENTION_S = 3600

LICIT_ALLOWED_REASONS: frozenset[str | None] = (
    ALLOWED_REASONS
    | wire.REFUSALS
    | frozenset(
        {
            "unapproved",
            "nonce_cache_full",
            "pair_approved",
            "pair_locked",
            "grant_set",
            # A person chose which commands of an MCP tool agents get (16 Dec 2026).
            "allow_read",
            "allow_all",
        }
    )
)


def valid_person_name(name: Any) -> bool:
    return ports.valid_person(name) and name not in RESERVED_PERSON_NAMES


def valid_caller_name(name: Any) -> bool:
    return isinstance(name, str) and CALLER_NAME_RE.fullmatch(name) is not None


def _scoped_binding(principal: str, binding: str) -> str:
    if not binding:
        return ""
    if "/" in binding:
        return binding
    return f"{principal}/{binding}"


class LicitCatalog:
    """Live `core.mcp.CatalogProtocol` backed by `LicitStore`'s connections cache."""

    def __init__(self, store: LicitStore) -> None:
        self._store = store

    @property
    def operations(self) -> dict[str, StaticCatalogEntry]:
        return self._store._catalog_entries()

    def entry(self, name: str) -> StaticCatalogEntry | None:
        if not isinstance(name, str) or not name:
            return None
        return self._store._catalog_entries().get(name)

    def operation_names(self) -> frozenset[str]:
        return frozenset(self.operations)


class LicitStore:
    """Durable direct-SQLite front `ControlStore` in one 0600 file."""

    def __init__(
        self,
        path: str | Path,
        *,
        clock: Callable[[], float] = time.time,
        rate_limit_requests: int = DEFAULT_RATE_LIMIT_REQUESTS,
        rate_limit_window_s: float = DEFAULT_RATE_LIMIT_WINDOW_S,
        max_refusals_per_minute: int = DEFAULT_MAX_REFUSALS_PER_MINUTE,
        max_receipt_rows: int = DEFAULT_MAX_RECEIPT_ROWS,
    ) -> None:
        if not isinstance(path, (str, Path)):
            raise TypeError("store path must be a path")
        raw = str(path)
        if not raw.strip() or raw == ":memory:" or raw.startswith("file:"):
            raise ValueError("store path must be a regular file path")
        if not callable(clock):
            raise TypeError("clock must be callable")
        if type(rate_limit_requests) is not int or rate_limit_requests <= 0:
            raise ValueError("rate_limit_requests must be a positive integer")
        if (
            isinstance(rate_limit_window_s, bool)
            or not isinstance(rate_limit_window_s, (int, float))
            or rate_limit_window_s <= 0
        ):
            raise ValueError("rate_limit_window_s must be positive")
        if type(max_refusals_per_minute) is not int or max_refusals_per_minute <= 0:
            raise ValueError("max_refusals_per_minute must be a positive integer")
        if type(max_receipt_rows) is not int or max_receipt_rows <= 0:
            raise ValueError("max_receipt_rows must be a positive integer")

        target = Path(raw)
        try:
            lst = os.lstat(target)
        except FileNotFoundError:
            lst = None
        if lst is not None and stat.S_ISLNK(lst.st_mode):
            raise ValueError("store path must not be a symlink")

        o_nofollow = getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(target, os.O_RDWR | os.O_CREAT | os.O_EXCL | o_nofollow, 0o600)
        except FileExistsError:
            try:
                lst = os.lstat(target)
            except OSError as exc:
                raise ValueError("store path is not accessible") from exc
            if stat.S_ISLNK(lst.st_mode):
                raise ValueError("store path must not be a symlink")
            if not stat.S_ISREG(lst.st_mode):
                raise ValueError("store path is not a regular file")
            if stat.S_IMODE(lst.st_mode) & 0o077:
                raise PermissionError("store file must not be readable by group or others")
        else:
            os.close(fd)

        self._path = target
        self._clock = clock
        self._lock = threading.RLock()
        self._conn: sqlite3.Connection | None = None
        self._max_refusals_per_minute = max_refusals_per_minute
        self._max_receipt_rows = max_receipt_rows
        self._rate_limiter = RateLimiter(
            max_requests=rate_limit_requests,
            window_seconds=float(rate_limit_window_s),
            clock=clock,
        )
        # In-memory refusal overflow buffer within the active 60s window (F-04).
        self._refusal_win_start = 0
        self._refusal_win_count = 0
        self._pending_overflow_total = 0
        self._pending_overflow_by_reason: dict[str, int] = {}
        # Pending op refs admitted by this store instance (F-09).
        self._live_pending: set[str] = set()
        # Read-only parsed cache of connections table, keyed by meta.revision.
        self._catalog_rev = -1
        self._catalog_cache: dict[str, StaticCatalogEntry] = {}

        conn = sqlite3.connect(
            str(target),
            timeout=5.0,
            isolation_level=None,
            check_same_thread=False,
        )
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA busy_timeout = 5000")
            conn.execute("PRAGMA synchronous = FULL")
            conn.execute("PRAGMA journal_mode = DELETE")
            conn.execute("PRAGMA foreign_keys = ON")
            self._init_schema(conn, now_ns=self._now_ns())
        except Exception:
            conn.close()
            raise
        self._conn = conn

    def __repr__(self) -> str:
        return f"LicitStore(name={self._path.name!r})"

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def close(self) -> None:
        with self._lock:
            conn = self._conn
            if conn is not None and (self._live_pending or self._pending_overflow_total > 0):
                try:
                    conn.execute("BEGIN IMMEDIATE")
                    try:
                        for ref in list(self._live_pending):
                            conn.execute(
                                "UPDATE pending_ops SET state = 'aborted' WHERE ref = ? AND state = 'pending'",
                                (ref,),
                            )
                        self._flush_refusal_overflow_in_tx(conn)
                        conn.execute("COMMIT")
                    except sqlite3.Error:
                        try:
                            conn.execute("ROLLBACK")
                        except sqlite3.Error:
                            pass
                except sqlite3.Error:
                    pass
            self._live_pending.clear()
            self._conn = None
            if conn is not None:
                try:
                    conn.close()
                except sqlite3.Error:
                    return

    def _db(self) -> sqlite3.Connection:
        if self._conn is None:
            raise Unavailable("Unavailable")
        return self._conn

    def _now_s(self) -> int:
        return max(1, int(self._clock()))

    def _now_ns(self) -> int:
        return max(1, int(self._clock() * 1_000_000_000))

    @staticmethod
    def _migrate_receipts_columns(conn: sqlite3.Connection) -> None:
        """Add `is_private` and `private_owner` to Round-1 databases and backfill."""
        cols = {
            str(r["name"]) for r in conn.execute("PRAGMA table_info(receipts)").fetchall()
        }
        added_is_private = False
        if "is_private" not in cols:
            conn.execute("ALTER TABLE receipts ADD COLUMN is_private INTEGER NOT NULL DEFAULT 0")
            added_is_private = True
        if "private_owner" not in cols:
            conn.execute("ALTER TABLE receipts ADD COLUMN private_owner TEXT")

        if not added_is_private:
            return

        people = [str(r["name"]) for r in conn.execute("SELECT name FROM people").fetchall()]
        conn_owners: dict[str, str | None] = {
            str(r["name"]): (str(r["owner"]) if r["owner"] is not None else None)
            for r in conn.execute("SELECT name, owner FROM connections").fetchall()
        }
        distinct_conns = [
            str(r["connection"])
            for r in conn.execute(
                "SELECT DISTINCT connection FROM receipts WHERE connection IS NOT NULL"
            ).fetchall()
        ]
        for c_name in distinct_conns:
            if c_name in conn_owners:
                owner = conn_owners[c_name]
                if owner is None:
                    conn.execute(
                        "UPDATE receipts SET is_private = 0, private_owner = NULL WHERE connection = ?",
                        (c_name,),
                    )
                else:
                    conn.execute(
                        "UPDATE receipts SET is_private = 1, private_owner = ? WHERE connection = ?",
                        (owner, c_name),
                    )
            elif ports.is_private_id(c_name):
                owner = next((p for p in people if ports.belongs_to(c_name, p)), None)
                conn.execute(
                    "UPDATE receipts SET is_private = 1, private_owner = ? WHERE connection = ?",
                    (owner, c_name),
                )
            else:
                # Undecidable: treat as private to nobody-but-admin-count.
                conn.execute(
                    "UPDATE receipts SET is_private = 1, private_owner = NULL WHERE connection = ?",
                    (c_name,),
                )

    @staticmethod
    def _migrate_grants_columns(conn: sqlite3.Connection) -> None:
        """Add `is_private` and `private_owner` to older `grants` tables and backfill."""
        cols = {str(r["name"]) for r in conn.execute("PRAGMA table_info(grants)").fetchall()}
        added = False
        if "is_private" not in cols:
            conn.execute("ALTER TABLE grants ADD COLUMN is_private INTEGER NOT NULL DEFAULT 0")
            added = True
        if "private_owner" not in cols:
            conn.execute("ALTER TABLE grants ADD COLUMN private_owner TEXT")
            added = True
        if not added:
            return
        for r in conn.execute(
            "SELECT name, owner FROM connections WHERE owner IS NOT NULL"
        ).fetchall():
            conn.execute(
                "UPDATE grants SET is_private = 1, private_owner = ? WHERE connection = ?",
                (str(r["owner"]), str(r["name"])),
            )
        people = [str(r["name"]) for r in conn.execute("SELECT name FROM people").fetchall()]
        for r in conn.execute("SELECT DISTINCT connection FROM grants WHERE is_private = 0").fetchall():
            c_name = str(r["connection"])
            if ports.is_private_id(c_name):
                owner = next((p for p in people if ports.belongs_to(c_name, p)), None)
                conn.execute(
                    "UPDATE grants SET is_private = 1, private_owner = ? WHERE connection = ?",
                    (owner, c_name),
                )

    @staticmethod
    def _migrate_connections_columns(conn: sqlite3.Connection) -> None:
        """Add `held` (count of tools not offered) and `allow` to older `connections` tables."""
        cols = {str(r["name"]) for r in conn.execute("PRAGMA table_info(connections)").fetchall()}
        if "held" not in cols:
            conn.execute("ALTER TABLE connections ADD COLUMN held INTEGER NOT NULL DEFAULT 0")
        if "allow" not in cols:
            conn.execute("ALTER TABLE connections ADD COLUMN allow TEXT NOT NULL DEFAULT 'read'")

    @staticmethod
    def _migrate_device_nonces_columns(conn: sqlite3.Connection) -> None:
        """Add `pool` column to older `device_nonces` tables (F-04)."""
        cols = {str(r["name"]) for r in conn.execute("PRAGMA table_info(device_nonces)").fetchall()}
        if "pool" not in cols:
            conn.execute("ALTER TABLE device_nonces ADD COLUMN pool TEXT NOT NULL DEFAULT 'approved'")

    @classmethod
    def _init_schema(cls, conn: sqlite3.Connection, *, now_ns: int) -> None:
        conn.execute("BEGIN IMMEDIATE")
        try:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS meta (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS gates (
                    name TEXT PRIMARY KEY,
                    active INTEGER NOT NULL,
                    generation INTEGER NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS people (
                    name TEXT PRIMARY KEY,
                    created_at INTEGER NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS callers (
                    kind TEXT NOT NULL,
                    key TEXT NOT NULL,
                    person TEXT NOT NULL,
                    name TEXT NOT NULL,
                    public_key BLOB,
                    created_at INTEGER NOT NULL,
                    PRIMARY KEY (kind, key),
                    UNIQUE (person, name),
                    FOREIGN KEY (person) REFERENCES people(name)
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS grants (
                    person TEXT NOT NULL,
                    connection TEXT NOT NULL,
                    workspace TEXT NOT NULL,
                    resources_json TEXT NOT NULL,
                    version INTEGER NOT NULL,
                    active INTEGER NOT NULL,
                    updated_at INTEGER NOT NULL,
                    is_private INTEGER NOT NULL DEFAULT 0,
                    private_owner TEXT,
                    PRIMARY KEY (person, connection),
                    FOREIGN KEY (person) REFERENCES people(name)
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS pending_ops (
                    ref TEXT PRIMARY KEY,
                    principal TEXT NOT NULL,
                    binding TEXT NOT NULL,
                    provider TEXT NOT NULL,
                    operation TEXT NOT NULL,
                    grant_version INTEGER NOT NULL,
                    gens_digest TEXT NOT NULL,
                    state TEXT NOT NULL,
                    created_ns INTEGER NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS connections (
                    name TEXT PRIMARY KEY,
                    engine TEXT NOT NULL,
                    connector TEXT NOT NULL,
                    owner TEXT,
                    slot_set INTEGER NOT NULL,
                    operations_json TEXT NOT NULL,
                    updated_at INTEGER NOT NULL,
                    held INTEGER NOT NULL DEFAULT 0,
                    allow TEXT NOT NULL DEFAULT 'read'
                )
                """
            )
            cls._migrate_connections_columns(conn)
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS private_connection_owners (
                    name TEXT PRIMARY KEY,
                    owner TEXT NOT NULL,
                    recorded_at INTEGER NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS pairings (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    device_id TEXT NOT NULL,
                    public_key BLOB NOT NULL,
                    label TEXT NOT NULL,
                    code_hash TEXT NOT NULL UNIQUE,
                    created_at INTEGER NOT NULL,
                    expires_at INTEGER NOT NULL,
                    status TEXT NOT NULL
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_pairings_device_status ON pairings(device_id, status)"
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS device_nonces (
                    device_id TEXT NOT NULL,
                    nonce TEXT NOT NULL,
                    hold_until INTEGER NOT NULL,
                    pool TEXT NOT NULL DEFAULT 'approved',
                    PRIMARY KEY (device_id, nonce)
                )
                """
            )
            cls._migrate_device_nonces_columns(conn)
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_device_nonces_hold_until ON device_nonces(hold_until)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_device_nonces_pool ON device_nonces(pool)"
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS receipts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    time_s INTEGER NOT NULL,
                    ref TEXT NOT NULL,
                    person TEXT NOT NULL,
                    caller TEXT,
                    method TEXT NOT NULL,
                    connection TEXT,
                    operation TEXT,
                    outcome TEXT NOT NULL,
                    reason TEXT,
                    is_private INTEGER NOT NULL DEFAULT 0,
                    private_owner TEXT
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS refusal_overflow (
                    reason TEXT PRIMARY KEY,
                    count INTEGER NOT NULL
                )
                """
            )
            cls._migrate_receipts_columns(conn)
            cls._migrate_grants_columns(conn)
            # Backfill private connection tombstones so deleted private names stay private (F-02).
            conn.execute(
                """
                INSERT OR IGNORE INTO private_connection_owners (name, owner, recorded_at)
                SELECT name, owner, updated_at FROM connections WHERE owner IS NOT NULL
                """
            )
            conn.execute(
                """
                INSERT OR IGNORE INTO private_connection_owners (name, owner, recorded_at)
                SELECT connection, COALESCE(private_owner, person), updated_at
                FROM grants WHERE is_private = 1
                """
            )
            conn.execute(
                "INSERT OR IGNORE INTO gates (name, active, generation) VALUES ('control', 1, 1)"
            )
            for key, val in (
                ("revision", "1"),
                ("pair_failures", "0"),
                ("pair_lockout_until", "0"),
                ("pair_failures_global", "0"),
                ("pair_lockout_until_global", "0"),
                ("pair_global_window_start", "0"),
                ("refusal_window_start", "0"),
                ("refusal_window_count", "0"),
                ("refusal_overflow_total", "0"),
            ):
                conn.execute("INSERT OR IGNORE INTO meta (key, value) VALUES (?, ?)", (key, val))
            if conn.execute("SELECT 1 FROM meta WHERE key = 'receipt_row_count'").fetchone() is None:
                rcpt_cnt = int(conn.execute("SELECT COUNT(*) FROM receipts").fetchone()[0])
                conn.execute(
                    "INSERT INTO meta (key, value) VALUES ('receipt_row_count', ?)",
                    (str(rcpt_cnt),),
                )
            # Sweep expired leftover pending admissions and prune old terminal rows (F-09).
            cutoff_pending_ns = now_ns - ports.MAX_FRAME_AGE_S * 1_000_000_000
            conn.execute(
                """
                UPDATE pending_ops SET state = 'aborted'
                WHERE state = 'pending' AND (created_ns < ? OR created_ns > ?)
                """,
                (cutoff_pending_ns, now_ns),
            )
            cutoff_terminal_ns = now_ns - PENDING_OP_RETENTION_S * 1_000_000_000
            conn.execute(
                "DELETE FROM pending_ops WHERE state != 'pending' AND created_ns < ?",
                (cutoff_terminal_ns,),
            )
            conn.execute("COMMIT")
        except Exception:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise

    @contextmanager
    def _tx(self, *, commit: bool = True) -> Iterator[sqlite3.Connection]:
        with self._lock:
            conn = self._db()
            try:
                conn.execute("BEGIN IMMEDIATE" if commit else "BEGIN")
            except sqlite3.Error as exc:
                raise Unavailable("Unavailable") from exc
            try:
                yield conn
                if commit:
                    conn.execute("COMMIT")
                else:
                    conn.execute("ROLLBACK")
            except sqlite3.Error as exc:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise Unavailable("Unavailable") from exc
            except Exception:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise

    @staticmethod
    def _bump_revision(conn: sqlite3.Connection) -> int:
        row = conn.execute("SELECT value FROM meta WHERE key = 'revision'").fetchone()
        new_rev = (int(row["value"]) if row is not None else 0) + 1
        conn.execute(
            "INSERT OR REPLACE INTO meta (key, value) VALUES ('revision', ?)",
            (str(new_rev),),
        )
        return new_rev

    @staticmethod
    def _meta_int(conn: sqlite3.Connection, key: str, default: int = 0) -> int:
        row = conn.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
        return int(row["value"]) if row is not None else default

    @staticmethod
    def _set_meta_int(conn: sqlite3.Connection, key: str, value: int) -> None:
        conn.execute(
            "INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)",
            (key, str(value)),
        )

    def revision(self) -> int:
        with self._tx(commit=False) as conn:
            return self._meta_int(conn, "revision", 0)

    def reload_if_changed(self) -> bool:
        """No-op hook kept for callers; state is read transactionally from SQLite."""
        return False

    # ------------------------------------------------------------ internal gate & owner helpers

    @staticmethod
    def _active_gate_gen(conn: sqlite3.Connection, name: str) -> int | None:
        row = conn.execute(
            "SELECT generation FROM gates WHERE name = ? AND active = 1", (name,)
        ).fetchone()
        return int(row["generation"]) if row is not None else None

    @classmethod
    def _read_active_gates(
        cls, conn: sqlite3.Connection, principal: str, binding: str
    ) -> GateSnapshot:
        ctrl_gen = cls._active_gate_gen(conn, "control")
        prin_gen = cls._active_gate_gen(conn, f"principal:{principal}")
        if ctrl_gen is None or prin_gen is None:
            raise Denied()
        scoped = _scoped_binding(principal, binding)
        bind_gen: int | None = None
        if scoped:
            bind_gen = cls._active_gate_gen(conn, f"client:{scoped}")
            if bind_gen is None:
                raise Denied()
        return GateSnapshot(
            principal=principal,
            binding=scoped,
            control=ctrl_gen,
            principal_gen=prin_gen,
            binding_gen=bind_gen,
        )

    @staticmethod
    def _owner_from_private_id(
        conn: sqlite3.Connection, connection: str, *, hint_person: str | None = None
    ) -> str | None:
        if (
            hint_person is not None
            and ports.valid_person(hint_person)
            and ports.belongs_to(connection, hint_person)
        ):
            exists = conn.execute(
                "SELECT 1 FROM people WHERE name = ?", (hint_person,)
            ).fetchone()
            if exists is not None:
                return hint_person
        for row in conn.execute("SELECT name FROM people").fetchall():
            name = str(row["name"])
            if ports.belongs_to(connection, name):
                return name
        return None

    @classmethod
    def _private_owner_of(
        cls, conn: sqlite3.Connection, connection: str, *, hint_person: str | None = None
    ) -> tuple[bool, str | None]:
        """Return `(is_private, owner)` from connections, tombstones, grants, or private-id tags."""
        row = conn.execute(
            "SELECT owner FROM connections WHERE name = ?", (connection,)
        ).fetchone()
        if row is not None and row["owner"] is not None:
            return True, str(row["owner"])
        tomb = conn.execute(
            "SELECT owner FROM private_connection_owners WHERE name = ?", (connection,)
        ).fetchone()
        if tomb is not None:
            return True, str(tomb["owner"])
        g_priv = conn.execute(
            "SELECT private_owner, person FROM grants WHERE connection = ? AND is_private = 1 LIMIT 1",
            (connection,),
        ).fetchone()
        if g_priv is not None:
            owner = (
                str(g_priv["private_owner"])
                if g_priv["private_owner"] is not None
                else str(g_priv["person"])
            )
            return True, owner
        if ports.is_private_id(connection):
            return True, cls._owner_from_private_id(conn, connection, hint_person=hint_person)
        return False, None

    def _flush_refusal_overflow_in_tx(self, conn: sqlite3.Connection) -> None:
        if self._pending_overflow_total <= 0:
            return
        total = self._meta_int(conn, "refusal_overflow_total", 0) + self._pending_overflow_total
        self._set_meta_int(conn, "refusal_overflow_total", total)
        for rkey, delta in self._pending_overflow_by_reason.items():
            conn.execute(
                """
                INSERT INTO refusal_overflow (reason, count) VALUES (?, ?)
                ON CONFLICT(reason) DO UPDATE SET count = count + ?
                """,
                (rkey, delta, delta),
            )
        self._pending_overflow_total = 0
        self._pending_overflow_by_reason.clear()

    def _insert_receipt_in_tx(
        self,
        conn: sqlite3.Connection,
        *,
        principal: Any = "unmapped",
        binding: Any = None,
        method: Any = "other",
        provider: Any = None,
        operation: Any = None,
        outcome: Any = "denied",
        reason: Any = None,
        ref: Any = None,
    ) -> str:
        self._flush_refusal_overflow_in_tx(conn)

        safe_person = principal if isinstance(principal, str) else "unmapped"
        if safe_person not in ("admin", "unmapped"):
            exists = conn.execute(
                "SELECT 1 FROM people WHERE name = ?", (safe_person,)
            ).fetchone()
            if exists is None:
                safe_person = "unmapped"

        safe_caller: str | None = None
        if isinstance(binding, str) and binding and safe_person not in ("admin", "unmapped"):
            raw_caller = binding.split("/", 1)[1] if "/" in binding else binding
            c_exists = conn.execute(
                "SELECT 1 FROM callers WHERE person = ? AND name = ?",
                (safe_person, raw_caller),
            ).fetchone()
            if c_exists is not None:
                safe_caller = raw_caller

        safe_method = sanitize_method(method)
        safe_outcome = (
            outcome if isinstance(outcome, str) and outcome in ALLOWED_OUTCOMES else "denied"
        )
        safe_reason = reason if (reason is None or reason in LICIT_ALLOWED_REASONS) else None
        safe_ref = ref if isinstance(ref, str) and _REF_RE.fullmatch(ref) else uuid4().hex
        now_s = self._now_s()

        # Bound unauthenticated refusal receipts per minute; count overflow in memory/SQLite.
        if safe_person == "unmapped" and safe_outcome == "denied":
            win_start = self._meta_int(conn, "refusal_window_start", 0)
            win_count = self._meta_int(conn, "refusal_window_count", 0)
            if win_start <= 0 or now_s < win_start or (now_s - win_start) >= 60:
                win_start = now_s
                win_count = 0
            if win_count >= self._max_refusals_per_minute:
                self._refusal_win_start = win_start
                self._refusal_win_count = win_count
                overflow_total = self._meta_int(conn, "refusal_overflow_total", 0) + 1
                self._set_meta_int(conn, "refusal_overflow_total", overflow_total)
                reason_key = safe_reason or "unknown"
                conn.execute(
                    """
                    INSERT INTO refusal_overflow (reason, count) VALUES (?, 1)
                    ON CONFLICT(reason) DO UPDATE SET count = count + 1
                    """,
                    (reason_key,),
                )
                return safe_ref
            self._set_meta_int(conn, "refusal_window_start", win_start)
            self._set_meta_int(conn, "refusal_window_count", win_count + 1)
            self._refusal_win_start = win_start
            self._refusal_win_count = win_count + 1

        safe_conn: str | None = None
        safe_op: str | None = None
        is_private = 0
        private_owner: str | None = None

        if isinstance(provider, str) and provider:
            conn_row = conn.execute(
                "SELECT owner, operations_json FROM connections WHERE name = ?",
                (provider,),
            ).fetchone()
            hint = safe_person if safe_person not in ("admin", "unmapped") else None
            is_priv, priv_owner = self._private_owner_of(conn, provider, hint_person=hint)
            if is_priv:
                if priv_owner is not None and safe_person == priv_owner:
                    is_private = 1
                    private_owner = priv_owner
                    safe_conn = provider
                    if isinstance(operation, str) and operation:
                        if conn_row is not None:
                            ops = json.loads(conn_row["operations_json"])
                            if any(op["name"] == operation for op in ops):
                                safe_op = operation
                        elif (
                            operation.startswith(f"{provider}_")
                            and wire._OPERATION_RE.fullmatch(operation) is not None
                        ):
                            safe_op = operation
                elif safe_person == "admin" and safe_method == "admin":
                    # Admin grant/revoke on a private connection stays hidden in admin count.
                    is_private = 1
                    private_owner = priv_owner
                    safe_conn = None
                    safe_op = None
                else:
                    # F-01/F-02: never leak another person's private connection or operation in receipts.
                    safe_conn = None
                    safe_op = None
                    if safe_reason == "no_grant":
                        safe_reason = "unknown_operation"
            elif conn_row is not None:
                safe_conn = provider
                if isinstance(operation, str) and operation:
                    ops = json.loads(conn_row["operations_json"])
                    if any(op["name"] == operation for op in ops):
                        safe_op = operation
            else:
                # Shared connection granted before first describe().
                g_row = conn.execute(
                    "SELECT 1 FROM grants WHERE connection = ? AND is_private = 0 LIMIT 1",
                    (provider,),
                ).fetchone()
                if g_row is not None:
                    safe_conn = provider

        conn.execute(
            """
            INSERT INTO receipts (
                time_s, ref, person, caller, method, connection, operation,
                outcome, reason, is_private, private_owner
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                now_s,
                safe_ref,
                safe_person,
                safe_caller,
                safe_method,
                safe_conn,
                safe_op,
                safe_outcome,
                safe_reason,
                is_private,
                private_owner,
            ),
        )

        # Enforce total receipt row cap using tracked meta counter (F-11).
        rcpt_count = self._meta_int(conn, "receipt_row_count", -1)
        if rcpt_count < 0:
            rcpt_count = int(conn.execute("SELECT COUNT(*) FROM receipts").fetchone()[0])
        else:
            rcpt_count += 1
        if rcpt_count > self._max_receipt_rows:
            excess = rcpt_count - self._max_receipt_rows
            cur = conn.execute(
                "DELETE FROM receipts WHERE id IN (SELECT id FROM receipts ORDER BY id ASC LIMIT ?)",
                (excess,),
            )
            if cur.rowcount < excess:
                rcpt_count = int(conn.execute("SELECT COUNT(*) FROM receipts").fetchone()[0])
            else:
                rcpt_count -= cur.rowcount
        self._set_meta_int(conn, "receipt_row_count", rcpt_count)
        return safe_ref

    # ------------------------------------------------------------ catalog

    def catalog(self) -> LicitCatalog:
        """Return a live `CatalogProtocol` reflecting cached engine connections."""
        return LicitCatalog(self)

    def _catalog_entries(self) -> dict[str, StaticCatalogEntry]:
        with self._tx(commit=False) as conn:
            rev = self._meta_int(conn, "revision", 0)
            if rev == self._catalog_rev:
                return dict(self._catalog_cache)
            rows = conn.execute(
                "SELECT name, operations_json FROM connections ORDER BY name"
            ).fetchall()
            entries: dict[str, StaticCatalogEntry] = {}
            for row in rows:
                c_name = str(row["name"])
                for op_dict in json.loads(row["operations_json"]):
                    req_any = op_dict.get("requires_any")
                    op = Operation(
                        name=op_dict["name"],
                        description=op_dict["description"],
                        input_schema=op_dict["input_schema"],
                        effect=False,
                        requires_any=None if req_any is None else frozenset(req_any),
                    )
                    if op.name in entries:
                        raise ValueError(f"duplicate catalog operation: {op.name}")
                    entries[op.name] = StaticCatalogEntry(provider=c_name, operation=op)
            self._catalog_cache = entries
            self._catalog_rev = rev
            return dict(entries)

    # ------------------------------------------------------------ people

    def add_person(self, name: str) -> None:
        if not valid_person_name(name):
            raise ValueError("bad person name")
        with self._tx(commit=True) as conn:
            if conn.execute("SELECT 1 FROM people WHERE name = ?", (name,)).fetchone() is not None:
                raise ValueError(f"person already exists: {name}")
            conn.execute(
                "INSERT INTO people (name, created_at) VALUES (?, ?)", (name, self._now_s())
            )
            conn.execute(
                "INSERT INTO gates (name, active, generation) VALUES (?, 1, 1)",
                (f"principal:{name}",),
            )
            self._bump_revision(conn)

    def has_person(self, name: str) -> bool:
        if not isinstance(name, str):
            return False
        with self._tx(commit=False) as conn:
            return (
                conn.execute("SELECT 1 FROM people WHERE name = ?", (name,)).fetchone() is not None
            )

    def is_person_active(self, person: str) -> bool:
        """True only for a known person when neither the person nor global control is stopped."""
        if not valid_person_name(person):
            return False
        with self._tx(commit=False) as conn:
            if self._active_gate_gen(conn, "control") is None:
                return False
            row = conn.execute(
                """
                SELECT g.active
                FROM people p
                JOIN gates g ON g.name = 'principal:' || p.name
                WHERE p.name = ?
                """,
                (person,),
            ).fetchone()
            return bool(row is not None and int(row["active"]) == 1)

    def list_people(self) -> list[dict[str, Any]]:
        with self._tx(commit=False) as conn:
            rows = conn.execute(
                """
                SELECT p.name, g.active, g.generation
                FROM people p
                JOIN gates g ON g.name = 'principal:' || p.name
                ORDER BY p.name
                """
            ).fetchall()
            return [
                {
                    "name": str(r["name"]),
                    "active": bool(r["active"]),
                    "generation": int(r["generation"]),
                }
                for r in rows
            ]

    # ------------------------------------------------------------ callers

    def add_caller(
        self,
        caller: ports.Caller,
        person: str,
        caller_name: str,
        *,
        public_key: bytes | None = None,
    ) -> None:
        if not isinstance(caller, ports.Caller):
            raise TypeError("caller must be a ports.Caller")
        if not valid_person_name(person):
            raise ValueError("bad person name")
        if not valid_caller_name(caller_name):
            raise ValueError("bad caller name")
        if public_key is not None:
            if not isinstance(public_key, (bytes, bytearray)) or len(public_key) != signing.PUBLIC_KEY_BYTES:
                raise ValueError("public_key must be 32 bytes")
            if caller.kind == "device" and signing.key_id(bytes(public_key)) != caller.key:
                raise ValueError("caller key does not match public_key")

        with self._tx(commit=True) as conn:
            if conn.execute("SELECT 1 FROM people WHERE name = ?", (person,)).fetchone() is None:
                raise ValueError(f"unknown person: {person}")
            try:
                conn.execute(
                    """
                    INSERT INTO callers (kind, key, person, name, public_key, created_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        caller.kind,
                        caller.key,
                        person,
                        caller_name,
                        bytes(public_key) if public_key is not None else None,
                        self._now_s(),
                    ),
                )
            except sqlite3.IntegrityError:
                raise ValueError("caller already exists") from None
            conn.execute(
                "INSERT INTO gates (name, active, generation) VALUES (?, 1, 1)",
                (f"client:{_scoped_binding(person, caller_name)}",),
            )
            self._bump_revision(conn)

    def list_callers(self, *, person: str | None = None) -> list[dict[str, Any]]:
        with self._tx(commit=False) as conn:
            ctrl_active = self._active_gate_gen(conn, "control") is not None
            params: list[Any] = []
            where = ""
            if person is not None:
                where = "WHERE c.person = ?"
                params.append(person)
            rows = conn.execute(
                f"""
                SELECT
                    c.person, c.name, c.kind, c.key,
                    gc.active AS caller_active,
                    gp.active AS person_active
                FROM callers c
                JOIN gates gc ON gc.name = 'client:' || c.person || '/' || c.name
                JOIN gates gp ON gp.name = 'principal:' || c.person
                {where}
                ORDER BY c.person, c.name
                """,
                params,
            ).fetchall()
            return [
                {
                    "person": str(r["person"]),
                    "caller": str(r["name"]),
                    "kind": str(r["kind"]),
                    "key": str(r["key"]),
                    "active": bool(r["caller_active"]),
                    "effective_active": bool(r["caller_active"])
                    and bool(r["person_active"])
                    and ctrl_active,
                }
                for r in rows
            ]

    def get_device_state(
        self, device_id: str, *, now: int | None = None
    ) -> tuple[str, bytes | None]:
        """Return `(state, public_key)` for a device key id.

        `state` is `'active'`, `'stopped'`, `'pending'`, or `'unknown'`.
        """
        check_now = self._now_s() if now is None else int(now)
        with self._tx(commit=False) as conn:
            c_row = conn.execute(
                "SELECT person, name, public_key FROM callers WHERE kind = 'device' AND key = ?",
                (device_id,),
            ).fetchone()
            if c_row is not None:
                person = str(c_row["person"])
                cname = str(c_row["name"])
                pub = bytes(c_row["public_key"]) if c_row["public_key"] is not None else None
                if (
                    self._active_gate_gen(conn, "control") is None
                    or self._active_gate_gen(conn, f"principal:{person}") is None
                    or self._active_gate_gen(conn, f"client:{_scoped_binding(person, cname)}") is None
                ):
                    return "stopped", pub
                return "active", pub

            p_row = conn.execute(
                """
                SELECT public_key FROM pairings
                WHERE device_id = ? AND status = 'pending' AND expires_at > ?
                ORDER BY id DESC LIMIT 1
                """,
                (device_id, check_now),
            ).fetchone()
            if p_row is not None:
                return "pending", bytes(p_row["public_key"])
            return "unknown", None

    @staticmethod
    def _resolve_caller_target_in_tx(
        conn: sqlite3.Connection, target: str, *, person: str | None = None
    ) -> tuple[str, str]:
        if not isinstance(target, str) or not target.strip():
            raise Denied()
        target = target.strip()
        if person is not None:
            row = conn.execute(
                "SELECT person, name FROM callers WHERE person = ? AND name = ?",
                (person, target),
            ).fetchone()
            if row is not None:
                return str(row["person"]), str(row["name"])
            raise Denied()
        if "/" in target:
            p, c = target.split("/", 1)
            row = conn.execute(
                "SELECT person, name FROM callers WHERE person = ? AND name = ?", (p, c)
            ).fetchone()
            if row is not None:
                return str(row["person"]), str(row["name"])
            raise Denied()
        dev_row = conn.execute(
            "SELECT person, name FROM callers WHERE kind = 'device' AND key = ?", (target,)
        ).fetchone()
        if dev_row is not None:
            return str(dev_row["person"]), str(dev_row["name"])
        matches = conn.execute(
            "SELECT person, name FROM callers WHERE name = ?", (target,)
        ).fetchall()
        if len(matches) == 1:
            return str(matches[0]["person"]), str(matches[0]["name"])
        raise Denied()

    def resolve_caller_target(self, target: str, *, person: str | None = None) -> tuple[str, str]:
        with self._tx(commit=False) as conn:
            return self._resolve_caller_target_in_tx(conn, target, person=person)

    # ------------------------------------------------------------ device nonces (F-06)

    def claim_device_nonce(
        self,
        device_id: str,
        nonce: str,
        *,
        hold_until: int,
        now: int,
        max_nonces: int,
        pool: str = "approved",
    ) -> str | None:
        """Persistently claim `(device_id, nonce)` until the clock is past `hold_until`.

        Returns `None` on first claim, `'replayed'` if already claimed, or
        `'nonce_cache_full'` if at capacity for `pool` (never evicts live nonces).
        """
        if type(hold_until) is not int or hold_until <= 0:
            raise ValueError("hold_until must be a positive integer")
        if type(now) is not int or now <= 0:
            raise ValueError("now must be a positive integer")
        if type(max_nonces) is not int or max_nonces <= 0:
            raise ValueError("max_nonces must be a positive integer")
        if pool not in ("approved", "pending"):
            raise ValueError("pool must be 'approved' or 'pending'")

        with self._tx(commit=True) as conn:
            conn.execute("DELETE FROM device_nonces WHERE hold_until < ?", (now,))
            existing = conn.execute(
                "SELECT 1 FROM device_nonces WHERE device_id = ? AND nonce = ?",
                (device_id, nonce),
            ).fetchone()
            if existing is not None:
                return "replayed"
            cnt_row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM device_nonces WHERE pool = ?", (pool,)
            ).fetchone()
            if int(cnt_row["cnt"]) >= max_nonces:
                return "nonce_cache_full"
            conn.execute(
                "INSERT INTO device_nonces (device_id, nonce, hold_until, pool) VALUES (?, ?, ?, ?)",
                (device_id, nonce, hold_until, pool),
            )
            return None

    # ------------------------------------------------------------ pairings DB ops (F-12, F-15)

    def list_pending_pairings(self, *, now: int | None = None) -> list[dict[str, Any]]:
        check_now = self._now_s() if now is None else int(now)
        with self._tx(commit=False) as conn:
            rows = conn.execute(
                """
                SELECT device_id, label, created_at, expires_at
                FROM pairings
                WHERE status = 'pending' AND expires_at > ?
                ORDER BY created_at ASC, id ASC
                """,
                (check_now,),
            ).fetchall()
            return [
                {
                    "device_id": str(r["device_id"]),
                    "label": str(r["label"]),
                    "created_at": int(r["created_at"]),
                    "expires_at": int(r["expires_at"]),
                }
                for r in rows
            ]

    def _create_pairing_tx(
        self,
        *,
        device_id: str,
        public_key: bytes,
        label: str,
        code_hash: str,
        now: int,
        ttl_s: int,
        max_pending: int,
    ) -> str:
        """Insert a new pending pairing row. Never replaces an existing row (F-15).

        Returns `'ok'`, `'already_paired'`, `'already_waiting'`, or `'full'`.
        """
        with self._tx(commit=True) as conn:
            conn.execute(
                "UPDATE pairings SET status = 'expired' WHERE status = 'pending' AND expires_at <= ?",
                (now,),
            )
            if (
                conn.execute(
                    "SELECT 1 FROM callers WHERE kind = 'device' AND key = ?", (device_id,)
                ).fetchone()
                is not None
            ):
                return "already_paired"
            if (
                conn.execute(
                    """
                    SELECT 1 FROM pairings
                    WHERE device_id = ? AND status = 'pending' AND expires_at > ?
                    """,
                    (device_id, now),
                ).fetchone()
                is not None
            ):
                return "already_waiting"
            cnt_row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM pairings WHERE status = 'pending' AND expires_at > ?",
                (now,),
            ).fetchone()
            if int(cnt_row["cnt"]) >= max_pending:
                return "full"
            conn.execute(
                """
                INSERT INTO pairings
                    (device_id, public_key, label, code_hash, created_at, expires_at, status)
                VALUES (?, ?, ?, ?, ?, ?, 'pending')
                """,
                (device_id, public_key, label, code_hash, now, now + ttl_s),
            )
            return "ok"

    def _approve_pairing_tx(
        self,
        *,
        code_hash: str | None,
        person: str,
        caller_name: str,
        now: int,
        max_failures: int,
        lockout_s: int,
        max_global_failures: int = DEFAULT_MAX_GLOBAL_PAIR_FAILURES,
    ) -> tuple[str, str | None]:
        """Atomically approve a pairing or record a per-person (and global backstop) failure."""
        p_fail_meta = f"pair_failures:{person}"
        p_lock_meta = f"pair_lockout_until:{person}"
        p_win_meta = f"pair_window_start:{person}"
        p_g_contrib_meta = f"pair_global_contrib:{person}"
        p_g_win_meta = f"pair_global_contrib_win:{person}"

        with self._tx(commit=True) as conn:
            # 0. Validate person and caller_name BEFORE code lookup or failure accounting (F-05).
            if conn.execute("SELECT 1 FROM people WHERE name = ?", (person,)).fetchone() is None:
                return "bad_person", None
            if (
                conn.execute(
                    "SELECT 1 FROM callers WHERE person = ? AND name = ?",
                    (person, caller_name),
                ).fetchone()
                is not None
            ):
                return "caller_exists", None

            # 1. Global backstop lockout check.
            g_lockout = self._meta_int(conn, "pair_lockout_until_global", 0)
            g_failures = self._meta_int(conn, "pair_failures_global", 0)
            g_win_start = self._meta_int(conn, "pair_global_window_start", 0)
            if now < g_lockout:
                return "locked", None
            if g_lockout > 0 and now >= g_lockout:
                g_failures = 0
                g_win_start = 0
                self._set_meta_int(conn, "pair_failures_global", 0)
                self._set_meta_int(conn, "pair_lockout_until_global", 0)
                self._set_meta_int(conn, "pair_global_window_start", 0)
            elif g_win_start > 0 and (now < g_win_start or (now - g_win_start) >= lockout_s):
                g_failures = 0
                g_win_start = 0
                self._set_meta_int(conn, "pair_failures_global", 0)
                self._set_meta_int(conn, "pair_global_window_start", 0)

            # 2. Per-person lockout and window decay check (F-05, F-12).
            p_lockout = self._meta_int(conn, p_lock_meta, 0)
            p_failures = self._meta_int(conn, p_fail_meta, 0)
            p_win_start = self._meta_int(conn, p_win_meta, 0)
            if now < p_lockout:
                return "locked", None
            if p_lockout > 0 and now >= p_lockout:
                p_failures = 0
                p_win_start = 0
                self._set_meta_int(conn, p_fail_meta, 0)
                self._set_meta_int(conn, p_lock_meta, 0)
                self._set_meta_int(conn, p_win_meta, 0)
            elif p_win_start > 0 and (now < p_win_start or (now - p_win_start) >= lockout_s):
                p_failures = 0
                p_win_start = 0
                self._set_meta_int(conn, p_fail_meta, 0)
                self._set_meta_int(conn, p_win_meta, 0)

            conn.execute(
                "UPDATE pairings SET status = 'expired' WHERE status = 'pending' AND expires_at <= ?",
                (now,),
            )

            pairing = None
            if code_hash is not None:
                pairing = conn.execute(
                    """
                    SELECT id, device_id, public_key
                    FROM pairings
                    WHERE code_hash = ? AND status = 'pending' AND expires_at > ?
                    """,
                    (code_hash, now),
                ).fetchone()

            if pairing is None:
                if p_win_start <= 0 or now < p_win_start or (now - p_win_start) >= lockout_s:
                    p_win_start = now
                    p_failures = 1
                else:
                    p_failures += 1

                if g_win_start <= 0 or now < g_win_start or (now - g_win_start) >= lockout_s:
                    g_win_start = now
                    g_failures = 0

                # Cap each person's contribution toward the global lockout at max_failures per window.
                p_g_win = self._meta_int(conn, p_g_win_meta, 0)
                p_g_contrib = self._meta_int(conn, p_g_contrib_meta, 0)
                if p_g_win != g_win_start:
                    p_g_win = g_win_start
                    p_g_contrib = 0
                if p_g_contrib < max_failures:
                    p_g_contrib += 1
                    g_failures += 1
                self._set_meta_int(conn, p_g_win_meta, p_g_win)
                self._set_meta_int(conn, p_g_contrib_meta, p_g_contrib)

                global_locked = g_failures >= max_global_failures
                person_locked = p_failures >= max_failures

                if global_locked:
                    self._set_meta_int(conn, "pair_failures_global", 0)
                    self._set_meta_int(conn, "pair_global_window_start", 0)
                    self._set_meta_int(conn, "pair_lockout_until_global", now + lockout_s)
                else:
                    self._set_meta_int(conn, "pair_failures_global", g_failures)
                    self._set_meta_int(conn, "pair_global_window_start", g_win_start)

                if person_locked:
                    self._set_meta_int(conn, p_fail_meta, 0)
                    self._set_meta_int(conn, p_win_meta, 0)
                    self._set_meta_int(conn, p_lock_meta, now + lockout_s)
                else:
                    self._set_meta_int(conn, p_fail_meta, p_failures)
                    self._set_meta_int(conn, p_win_meta, p_win_start)

                if global_locked or person_locked:
                    self._insert_receipt_in_tx(
                        conn,
                        principal="admin" if global_locked else person,
                        binding=None,
                        method="admin",
                        provider=None,
                        operation=None,
                        outcome="denied",
                        reason="pair_locked",
                    )
                    return "locked", None
                return "invalid", None

            device_id = str(pairing["device_id"])
            pub_bytes = bytes(pairing["public_key"])
            if (
                conn.execute(
                    "SELECT 1 FROM callers WHERE kind = 'device' AND key = ?", (device_id,)
                ).fetchone()
                is not None
            ):
                return "caller_exists", None

            conn.execute("UPDATE pairings SET status = 'approved' WHERE id = ?", (pairing["id"],))
            conn.execute(
                """
                INSERT INTO callers (kind, key, person, name, public_key, created_at)
                VALUES ('device', ?, ?, ?, ?, ?)
                """,
                (device_id, person, caller_name, pub_bytes, now),
            )
            conn.execute(
                "INSERT INTO gates (name, active, generation) VALUES (?, 1, 1)",
                (f"client:{_scoped_binding(person, caller_name)}",),
            )
            # Do NOT reset p_fail_meta / p_win_meta on a successful approval (F-05).
            self._bump_revision(conn)
            self._insert_receipt_in_tx(
                conn,
                principal=person,
                binding=caller_name,
                method="admin",
                provider=None,
                operation=None,
                outcome="allowed",
                reason="pair_approved",
            )
            return "ok", device_id

    # ------------------------------------------------------------ connections cache (F-10)

    def put_connections(self, engine_name: str, description: Mapping[str, Any]) -> None:
        """Replace cached connections for `engine_name`. Refuses collisions and owner changes."""
        if not isinstance(engine_name, str) or _ENGINE_NAME_RE.fullmatch(engine_name) is None:
            raise ValueError("bad engine name")
        if not isinstance(description, Mapping):
            raise TypeError("description must be a mapping")
        raw_conns = description.get("connections")
        if not isinstance(raw_conns, list):
            raise TypeError("description.connections must be a list")

        validated: list[tuple[str, str, str | None, bool, list[dict[str, Any]], int, str]] = []
        seen_names: set[str] = set()
        seen_ops: set[str] = set()
        for item in raw_conns:
            if not isinstance(item, Mapping):
                raise TypeError("each connection must be a mapping")
            c_name = item.get("name")
            c_connector = item.get("connector")
            c_owner = item.get("owner")
            c_slot_set = item.get("slot_set")
            c_ops = item.get("operations")
            if not ports.valid_connection_name(c_name):
                raise ValueError("bad connection name")
            if c_name in seen_names:
                raise ValueError(f"duplicate connection name: {c_name}")
            seen_names.add(c_name)
            if not isinstance(c_connector, str) or not c_connector.strip():
                raise ValueError("bad connector name")
            if c_owner is not None and not valid_person_name(c_owner):
                raise ValueError("bad connection owner")
            if ports.is_private_id(c_name) and (
                c_owner is None or not ports.belongs_to(c_name, c_owner)
            ):
                raise ValueError(f"private connection {c_name!r} owner mismatch")
            if type(c_slot_set) is not bool:
                raise TypeError("slot_set must be a bool")
            if not isinstance(c_ops, list):
                raise TypeError("operations must be a list")
            # Optional (the relay sends them): tools it holds back, and read/all.
            c_held_raw = item.get("held", [])
            if isinstance(c_held_raw, list):
                c_held = len(c_held_raw)
            elif type(c_held_raw) is int and c_held_raw >= 0:
                c_held = c_held_raw
            else:
                raise TypeError("held must be a list or a count")
            c_allow = item.get("allow", "read")
            if c_allow not in ("read", "all"):
                raise ValueError("allow must be read or all")

            op_prefix = f"{c_name}_"
            ops_clean: list[dict[str, Any]] = []
            for op in c_ops:
                if not isinstance(op, Mapping):
                    raise TypeError("each operation must be a mapping")
                op_name = op.get("name")
                op_desc = op.get("description")
                op_schema = op.get("input_schema")
                op_req = op.get("requires_any")
                if op.get("effect"):
                    raise ValueError(f"effect operations are forbidden: {op_name!r}")
                if not isinstance(op_name, str) or wire._OPERATION_RE.fullmatch(op_name) is None:
                    raise ValueError("bad operation name")
                if not op_name.startswith(op_prefix):
                    raise ValueError(f"operation {op_name!r} must start with {op_prefix!r}")
                if op_name in seen_ops:
                    raise ValueError(f"duplicate operation name: {op_name}")
                seen_ops.add(op_name)
                if not isinstance(op_desc, str):
                    raise TypeError("bad operation description")
                if not isinstance(op_schema, dict):
                    raise TypeError("bad operation input_schema")
                if op_req is not None:
                    if not isinstance(op_req, list) or not all(
                        isinstance(r, str) and r for r in op_req
                    ):
                        raise ValueError("bad operation requires_any")
                    op_req_clean: list[str] | None = sorted(set(op_req))
                else:
                    op_req_clean = None
                ops_clean.append(
                    {
                        "name": op_name,
                        "description": op_desc,
                        "input_schema": copy.deepcopy(op_schema),
                        "requires_any": op_req_clean,
                    }
                )
            validated.append((c_name, c_connector, c_owner, c_slot_set, ops_clean, c_held, c_allow))

        with self._tx(commit=True) as conn:
            other_names: set[str] = set()
            other_ops: set[str] = set()
            for r in conn.execute(
                "SELECT name, operations_json FROM connections WHERE engine != ?", (engine_name,)
            ).fetchall():
                other_names.add(str(r["name"]))
                for op_dict in json.loads(r["operations_json"]):
                    other_ops.add(str(op_dict["name"]))

            same_engine_owners: dict[str, str | None] = {
                str(r["name"]): (str(r["owner"]) if r["owner"] is not None else None)
                for r in conn.execute(
                    "SELECT name, owner FROM connections WHERE engine = ?", (engine_name,)
                ).fetchall()
            }

            for c_name, _, c_owner, _, ops_clean, _, _ in validated:
                if c_name in other_names:
                    raise ValueError(
                        f"connection {c_name!r} already registered by another engine"
                    )
                for op_dict in ops_clean:
                    if op_dict["name"] in other_ops:
                        raise ValueError(
                            f"operation {op_dict['name']!r} already registered by another engine"
                        )
                if c_name in same_engine_owners and same_engine_owners[c_name] != c_owner:
                    raise ValueError(f"connection {c_name!r} owner cannot change")
                tomb = conn.execute(
                    "SELECT owner FROM private_connection_owners WHERE name = ?", (c_name,)
                ).fetchone()
                if tomb is not None and str(tomb["owner"]) != c_owner:
                    raise ValueError(f"connection {c_name!r} owner cannot change")
                g_rows = conn.execute(
                    "SELECT person, is_private, private_owner FROM grants WHERE connection = ?",
                    (c_name,),
                ).fetchall()
                for gr in g_rows:
                    if int(gr["is_private"]) == 1:
                        g_owner = (
                            str(gr["private_owner"])
                            if gr["private_owner"] is not None
                            else str(gr["person"])
                        )
                        if c_owner != g_owner:
                            raise ValueError(f"connection {c_name!r} owner cannot change")
                    elif c_owner is not None and str(gr["person"]) != c_owner:
                        raise ValueError(f"connection {c_name!r} owner conflicts with existing grant")

            now = self._now_s()
            # Preserve private ownership tombstones for any existing connections before replacement (F-02).
            for old_name, old_owner in same_engine_owners.items():
                if old_owner is not None:
                    conn.execute(
                        """
                        INSERT OR IGNORE INTO private_connection_owners (name, owner, recorded_at)
                        VALUES (?, ?, ?)
                        """,
                        (old_name, old_owner, now),
                    )
            conn.execute("DELETE FROM connections WHERE engine = ?", (engine_name,))
            for c_name, c_connector, c_owner, c_slot_set, ops_clean, c_held, c_allow in validated:
                conn.execute(
                    """
                    INSERT INTO connections
                        (name, engine, connector, owner, slot_set, operations_json, updated_at,
                         held, allow)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        c_name,
                        engine_name,
                        c_connector,
                        c_owner,
                        1 if c_slot_set else 0,
                        json.dumps(ops_clean, sort_keys=True, separators=(",", ":")),
                        now,
                        c_held,
                        c_allow,
                    ),
                )
                if c_owner is not None:
                    conn.execute(
                        """
                        INSERT OR IGNORE INTO private_connection_owners (name, owner, recorded_at)
                        VALUES (?, ?, ?)
                        """,
                        (c_name, c_owner, now),
                    )
                    conn.execute(
                        """
                        UPDATE grants SET is_private = 1, private_owner = ?
                        WHERE connection = ? AND person = ?
                        """,
                        (c_owner, c_name, c_owner),
                    )
            self._bump_revision(conn)

    def engine_for_connection(self, connection: str) -> str | None:
        """Return the engine name that registered `connection`, or None."""
        if not isinstance(connection, str) or not connection:
            return None
        with self._tx(commit=False) as conn:
            row = conn.execute(
                "SELECT engine FROM connections WHERE name = ?", (connection,)
            ).fetchone()
            return str(row["engine"]) if row is not None else None

    @staticmethod
    def _public_connection_view(row: sqlite3.Row) -> dict[str, Any]:
        ops = json.loads(row["operations_json"])
        return {
            "name": str(row["name"]),
            "engine": str(row["engine"]),
            "connector": str(row["connector"]),
            "owner": str(row["owner"]) if row["owner"] is not None else None,
            "slot_set": bool(row["slot_set"]),
            "operations": [op["name"] for op in ops],
            "held": int(row["held"]),
            "allow": str(row["allow"]),
        }

    def connections_visible_to(self, person: str) -> list[dict[str, Any]]:
        """Return shared connections plus `person`'s own private connections."""
        if not valid_person_name(person):
            raise ValueError("bad person name")
        with self._tx(commit=False) as conn:
            rows = conn.execute(
                """
                SELECT name, engine, connector, owner, slot_set, operations_json, held, allow
                FROM connections
                WHERE owner IS NULL OR owner = ?
                ORDER BY name
                """,
                (person,),
            ).fetchall()
            out: list[dict[str, Any]] = []
            for r in rows:
                is_priv, priv_owner = self._private_owner_of(conn, str(r["name"]), hint_person=person)
                if is_priv and priv_owner != person:
                    continue
                out.append(self._public_connection_view(r))
            return out

    def admin_connections_summary(self) -> dict[str, Any]:
        """Return shared connections and only a count of private connections."""
        with self._tx(commit=False) as conn:
            rows = conn.execute(
                """
                SELECT name, engine, connector, owner, slot_set, operations_json, held, allow
                FROM connections
                ORDER BY name
                """
            ).fetchall()
            shared: list[dict[str, Any]] = []
            priv_count = 0
            for r in rows:
                is_priv, _ = self._private_owner_of(conn, str(r["name"]))
                if is_priv:
                    priv_count += 1
                else:
                    shared.append(self._public_connection_view(r))
            return {
                "connections": shared,
                "private_count": priv_count,
            }

    # ------------------------------------------------------------ grants

    def set_grant(self, person: str, connection: str, grant: Grant) -> int:
        if not valid_person_name(person):
            raise ValueError("bad person name")
        if not ports.valid_connection_name(connection):
            raise ValueError("bad connection name")
        if not isinstance(grant, Grant) or grant.principal != person or grant.provider != connection:
            raise ValueError("grant principal/provider mismatch")
        if not grant.workspace.strip() or not grant.resources:
            raise ValueError("grant workspace and resources must be non-empty")

        with self._tx(commit=True) as conn:
            if conn.execute("SELECT 1 FROM people WHERE name = ?", (person,)).fetchone() is None:
                raise ValueError(f"unknown person: {person}")
            is_priv, owner = self._private_owner_of(conn, connection, hint_person=person)
            if is_priv and owner != person:
                raise Denied()

            existing = conn.execute(
                "SELECT version FROM grants WHERE person = ? AND connection = ?",
                (person, connection),
            ).fetchone()
            next_ver = (int(existing["version"]) if existing is not None else 0) + 1
            now_s = self._now_s()
            conn.execute(
                """
                INSERT OR REPLACE INTO grants
                    (person, connection, workspace, resources_json, version, active, updated_at, is_private, private_owner)
                VALUES (?, ?, ?, ?, ?, 1, ?, ?, ?)
                """,
                (
                    person,
                    connection,
                    grant.workspace,
                    json.dumps(sorted(grant.resources), separators=(",", ":")),
                    next_ver,
                    now_s,
                    1 if is_priv else 0,
                    owner if is_priv else None,
                ),
            )
            if is_priv and owner is not None:
                conn.execute(
                    """
                    INSERT OR IGNORE INTO private_connection_owners (name, owner, recorded_at)
                    VALUES (?, ?, ?)
                    """,
                    (connection, owner, now_s),
                )
            self._bump_revision(conn)
            self._insert_receipt_in_tx(
                conn,
                principal="admin",
                binding=None,
                method="admin",
                provider=connection,
                operation=None,
                outcome="allowed",
                reason="grant_set",
            )
            return next_ver

    def revoke_grant(self, person: str, connection: str) -> None:
        if not valid_person_name(person):
            raise ValueError("bad person name")
        if not ports.valid_connection_name(connection):
            raise ValueError("bad connection name")

        with self._tx(commit=True) as conn:
            existing = conn.execute(
                "SELECT active FROM grants WHERE person = ? AND connection = ?",
                (person, connection),
            ).fetchone()
            if existing is not None and bool(existing["active"]):
                conn.execute(
                    """
                    UPDATE grants SET active = 0, updated_at = ?
                    WHERE person = ? AND connection = ?
                    """,
                    (self._now_s(), person, connection),
                )
                self._bump_revision(conn)
            # F-02: only pass connection to receipt if (person, connection) existed in grants
            # so revoking another person's private connection cannot leak via private_count.
            self._insert_receipt_in_tx(
                conn,
                principal="admin",
                binding=None,
                method="admin",
                provider=connection if existing is not None else None,
                operation=None,
                outcome="allowed",
                reason="grant_revoked",
            )

    # ------------------------------------------------------------ ControlStore protocol (F-02)

    def resolve(self, identity: Any) -> tuple[str, str] | None:
        """Resolve a verified `ports.Caller` to `(person, caller_name)` (gates enforce stops)."""
        if not isinstance(identity, ports.Caller):
            return None
        with self._tx(commit=False) as conn:
            row = conn.execute(
                "SELECT person, name FROM callers WHERE kind = ? AND key = ?",
                (identity.kind, identity.key),
            ).fetchone()
            if row is None:
                return None
            return str(row["person"]), str(row["name"])

    def gates(self, principal: str, binding: str) -> GateSnapshot:
        with self._tx(commit=False) as conn:
            return self._read_active_gates(conn, principal, binding)

    def grant(self, principal: str, provider: str) -> tuple[Grant, int] | None:
        with self._tx(commit=False) as conn:
            is_priv, owner = self._private_owner_of(conn, provider, hint_person=principal)
            if is_priv and owner != principal:
                return None
            row = conn.execute(
                """
                SELECT workspace, resources_json, version
                FROM grants
                WHERE person = ? AND connection = ? AND active = 1
                """,
                (principal, provider),
            ).fetchone()
            if row is None:
                return None
            grant_obj = Grant(
                principal=principal,
                provider=provider,
                workspace=str(row["workspace"]),
                resources=frozenset(json.loads(row["resources_json"])),
            )
            return grant_obj, int(row["version"])

    def admit(self, gen: GateSnapshot, op: AdmittedOp) -> str:
        with self._tx(commit=True) as conn:
            current = self._read_active_gates(conn, gen.principal, gen.binding)
            if current.digest() != gen.digest():
                raise Denied()
            is_priv, owner = self._private_owner_of(conn, op.provider, hint_person=gen.principal)
            if is_priv and owner != gen.principal:
                raise Denied()
            g_row = conn.execute(
                """
                SELECT version FROM grants
                WHERE person = ? AND connection = ? AND active = 1
                """,
                (gen.principal, op.provider),
            ).fetchone()
            if g_row is None or int(g_row["version"]) != op.grant_version:
                raise Denied()
            if gen.provider is not None and gen.provider != op.provider:
                raise Denied()
            if gen.grant_version is not None and gen.grant_version != op.grant_version:
                raise Denied()
            if gen.operation is not None and gen.operation != op.operation:
                raise Denied()

            now_ns = self._now_ns()
            cutoff_terminal_ns = now_ns - PENDING_OP_RETENTION_S * 1_000_000_000
            conn.execute(
                "DELETE FROM pending_ops WHERE state != 'pending' AND created_ns < ?",
                (cutoff_terminal_ns,),
            )

            ref = uuid4().hex
            conn.execute(
                """
                INSERT INTO pending_ops
                    (ref, principal, binding, provider, operation, grant_version, gens_digest, state, created_ns)
                VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', ?)
                """,
                (
                    ref,
                    gen.principal,
                    current.binding,
                    op.provider,
                    op.operation,
                    op.grant_version,
                    current.digest(),
                    now_ns,
                ),
            )
            self._live_pending.add(ref)
            return ref

    def release(self, ref: str, gen: GateSnapshot) -> None:
        """Atomically recheck gates, grant version, age, and pending state before release."""
        denied = False
        with self._tx(commit=True) as conn:
            owns_ref = ref in self._live_pending
            self._live_pending.discard(ref)
            row = conn.execute("SELECT * FROM pending_ops WHERE ref = ?", (ref,)).fetchone()
            eff_provider = gen.provider or (str(row["provider"]) if row is not None else None)
            eff_operation = gen.operation or (str(row["operation"]) if row is not None else None)
            deny_reason: str | None = None

            try:
                current = self._read_active_gates(conn, gen.principal, gen.binding)
            except Denied:
                deny_reason = "stopped"
                current = None

            if deny_reason is None and current is not None and current.digest() != gen.digest():
                deny_reason = "stopped"

            if deny_reason is None and row is not None:
                now_ns = self._now_ns()
                created_ns = int(row["created_ns"])
                if now_ns < created_ns or (now_ns - created_ns) > ports.MAX_FRAME_AGE_S * 1_000_000_000:
                    deny_reason = "expired"

            if deny_reason is None and (
                not owns_ref
                or row is None
                or row["state"] != "pending"
                or row["principal"] != gen.principal
                or current is None
                or row["binding"] != current.binding
                or row["gens_digest"] != current.digest()
                or (gen.provider is not None and row["provider"] != gen.provider)
                or (gen.operation is not None and row["operation"] != gen.operation)
                or (
                    gen.grant_version is not None
                    and int(row["grant_version"]) != gen.grant_version
                )
            ):
                deny_reason = "session_revoked"

            if deny_reason is None and row is not None:
                expected_version = (
                    gen.grant_version if gen.grant_version is not None else int(row["grant_version"])
                )
                row_person = str(row["principal"])
                row_prov = str(row["provider"])
                is_priv, owner = self._private_owner_of(conn, row_prov, hint_person=row_person)
                g_row = conn.execute(
                    """
                    SELECT version FROM grants
                    WHERE person = ? AND connection = ? AND active = 1
                    """,
                    (row_person, row_prov),
                ).fetchone()
                if (
                    (is_priv and owner != row_person)
                    or g_row is None
                    or int(g_row["version"]) != expected_version
                ):
                    deny_reason = "grant_revoked"

            if deny_reason is not None:
                conn.execute(
                    "UPDATE pending_ops SET state = 'held' WHERE ref = ? AND state = 'pending'",
                    (ref,),
                )
                self._insert_receipt_in_tx(
                    conn,
                    principal=gen.principal,
                    binding=gen.binding,
                    method="tools/call",
                    provider=eff_provider,
                    operation=eff_operation,
                    outcome="denied",
                    reason=deny_reason,
                    ref=ref,
                )
                denied = True
            else:
                assert row is not None
                conn.execute(
                    "UPDATE pending_ops SET state = 'released' WHERE ref = ? AND state = 'pending'",
                    (ref,),
                )
                self._insert_receipt_in_tx(
                    conn,
                    principal=str(row["principal"]),
                    binding=str(row["binding"]),
                    method="tools/call",
                    provider=str(row["provider"]),
                    operation=str(row["operation"]),
                    outcome="allowed",
                    reason=None,
                    ref=ref,
                )
        if denied:
            raise Denied()

    def abort(self, ref: str, outcome: str, reason: str) -> None:
        with self._tx(commit=True) as conn:
            self._live_pending.discard(ref)
            row = conn.execute("SELECT * FROM pending_ops WHERE ref = ?", (ref,)).fetchone()
            conn.execute(
                "UPDATE pending_ops SET state = 'aborted' WHERE ref = ? AND state = 'pending'",
                (ref,),
            )
            self._insert_receipt_in_tx(
                conn,
                principal=str(row["principal"]) if row is not None else "unmapped",
                binding=str(row["binding"]) if row is not None else None,
                method="tools/call",
                provider=str(row["provider"]) if row is not None else None,
                operation=str(row["operation"]) if row is not None else None,
                outcome=outcome,
                reason=reason,
                ref=ref,
            )

    def allow_rate(self, principal: str) -> bool:
        allowed, record_receipt = self._rate_limiter.check(principal)
        if not allowed:
            if record_receipt:
                safe_principal = "unmapped" if principal.startswith("unmapped:") else principal
                self.receipt(
                    principal=safe_principal,
                    method="other",
                    outcome="denied",
                    reason="rate_limited",
                )
            return False
        return True

    def _set_gate_state(self, target: str, *, active: bool) -> None:
        if not isinstance(target, str) or not target.strip():
            raise Denied()
        target = target.strip()
        with self._tx(commit=True) as conn:
            hold_kind: str = ""
            hold_principal: str = ""
            hold_binding: str = ""

            if target in ("all", "control"):
                gate_name = "control"
                reason = "control_lift" if active else "control_stop"
                hold_kind = "all"
            elif target.startswith(("client:", "caller:")):
                sub = target.split(":", 1)[1]
                p, c = self._resolve_caller_target_in_tx(conn, sub)
                scoped = _scoped_binding(p, c)
                gate_name = f"client:{scoped}"
                reason = "client_lift" if active else "client_stop"
                hold_kind, hold_principal, hold_binding = "client", p, scoped
            elif target.startswith("principal:"):
                p = target.split(":", 1)[1]
                gate_name = f"principal:{p}"
                reason = "principal_lift" if active else "principal_stop"
                hold_kind, hold_principal = "principal", p
            elif "/" in target:
                p, c = self._resolve_caller_target_in_tx(conn, target)
                scoped = _scoped_binding(p, c)
                gate_name = f"client:{scoped}"
                reason = "client_lift" if active else "client_stop"
                hold_kind, hold_principal, hold_binding = "client", p, scoped
            elif conn.execute("SELECT 1 FROM people WHERE name = ?", (target,)).fetchone() is not None:
                gate_name = f"principal:{target}"
                reason = "principal_lift" if active else "principal_stop"
                hold_kind, hold_principal = "principal", target
            else:
                p, c = self._resolve_caller_target_in_tx(conn, target)
                scoped = _scoped_binding(p, c)
                gate_name = f"client:{scoped}"
                reason = "client_lift" if active else "client_stop"
                hold_kind, hold_principal, hold_binding = "client", p, scoped

            cur = conn.execute(
                "UPDATE gates SET active = ?, generation = generation + 1 WHERE name = ?",
                (1 if active else 0, gate_name),
            )
            if cur.rowcount != 1:
                raise Denied()

            if not active:
                if hold_kind == "all":
                    conn.execute("UPDATE pending_ops SET state = 'held' WHERE state = 'pending'")
                elif hold_kind == "principal":
                    conn.execute(
                        "UPDATE pending_ops SET state = 'held' WHERE principal = ? AND state = 'pending'",
                        (hold_principal,),
                    )
                elif hold_kind == "client":
                    conn.execute(
                        """
                        UPDATE pending_ops SET state = 'held'
                        WHERE principal = ? AND binding = ? AND state = 'pending'
                        """,
                        (hold_principal, hold_binding),
                    )

            self._bump_revision(conn)
            self._insert_receipt_in_tx(
                conn,
                principal="admin",
                binding=None,
                method="admin",
                provider=None,
                operation=None,
                outcome="lift" if active else "hold",
                reason=reason,
            )

    def stop(self, target: str) -> None:
        self._set_gate_state(target, active=False)

    def lift(self, target: str) -> None:
        self._set_gate_state(target, active=True)

    def stop_person(self, person: str) -> None:
        self._set_gate_state(f"principal:{person}", active=False)

    def lift_person(self, person: str) -> None:
        self._set_gate_state(f"principal:{person}", active=True)

    def stop_caller(self, person: str, caller_name: str) -> None:
        self._set_gate_state(f"client:{person}/{caller_name}", active=False)

    def lift_caller(self, person: str, caller_name: str) -> None:
        self._set_gate_state(f"client:{person}/{caller_name}", active=True)

    # ------------------------------------------------------------ receipts (F-01, F-04)

    def receipt(self, **masked: Any) -> str:
        """Append one content-free masked receipt to SQLite and return its ref."""
        principal = masked.get("principal", masked.get("person", "unmapped"))
        outcome = masked.get("outcome", "denied")
        reason = masked.get("reason")
        ref = masked.get("ref")

        safe_person = principal if isinstance(principal, str) else "unmapped"
        safe_outcome = outcome if isinstance(outcome, str) and outcome in ALLOWED_OUTCOMES else "denied"
        if safe_person == "unmapped" and safe_outcome == "denied":
            safe_reason = reason if (reason is None or reason in LICIT_ALLOWED_REASONS) else None
            safe_ref = ref if isinstance(ref, str) and _REF_RE.fullmatch(ref) else uuid4().hex
            now_s = self._now_s()
            with self._lock:
                if (
                    self._conn is not None
                    and self._refusal_win_start > 0
                    and now_s >= self._refusal_win_start
                    and (now_s - self._refusal_win_start) < 60
                    and self._refusal_win_count >= self._max_refusals_per_minute
                ):
                    self._pending_overflow_total += 1
                    rkey = safe_reason or "unknown"
                    self._pending_overflow_by_reason[rkey] = (
                        self._pending_overflow_by_reason.get(rkey, 0) + 1
                    )
                    return safe_ref

        with self._tx(commit=True) as conn:
            return self._insert_receipt_in_tx(
                conn,
                principal=principal,
                binding=masked.get("binding", masked.get("caller")),
                method=masked.get("method", "other"),
                provider=masked.get("provider", masked.get("connection")),
                operation=masked.get("operation"),
                outcome=outcome,
                reason=reason,
                ref=ref,
            )

    def refusal_overflow_count(self) -> int:
        """Return the cumulative count of refusal receipts dropped by the per-minute cap."""
        with self._tx(commit=False) as conn:
            return self._meta_int(conn, "refusal_overflow_total", 0) + self._pending_overflow_total

    @staticmethod
    def _receipt_row_to_dict(r: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": int(r["id"]),
            "ref": str(r["ref"]),
            "person": str(r["person"]),
            "caller": r["caller"],
            "method": str(r["method"]),
            "connection": r["connection"],
            "operation": r["operation"],
            "outcome": str(r["outcome"]),
            "reason": r["reason"],
            "time": int(r["time_s"]),
        }

    def receipts(
        self,
        *,
        last: int | None = None,
        person: str | None = None,
    ) -> list[dict[str, Any]]:
        """Read masked receipts (chronological order among the last N).

        Private receipts are shown only when `person` matches their recorded
        `private_owner`; calling without `person` returns non-private rows only.
        """
        if last is not None and (type(last) is not int or last < 1):
            raise Invalid()
        if person is not None and not ports.valid_person(person):
            raise ValueError("bad person name")

        with self._tx(commit=False) as conn:
            params: list[Any] = []
            if person is not None:
                where = "WHERE person = ? AND (is_private = 0 OR private_owner = ?)"
                params.extend((person, person))
            else:
                where = "WHERE is_private = 0"
            if last is not None:
                sql = f"""
                    SELECT id, time_s, ref, person, caller, method, connection, operation, outcome, reason
                    FROM receipts
                    {where}
                    ORDER BY id DESC
                    LIMIT ?
                """
                params.append(last)
                rows = list(reversed(conn.execute(sql, params).fetchall()))
            else:
                sql = f"""
                    SELECT id, time_s, ref, person, caller, method, connection, operation, outcome, reason
                    FROM receipts
                    {where}
                    ORDER BY id ASC
                """
                rows = conn.execute(sql, params).fetchall()
            return [self._receipt_row_to_dict(r) for r in rows]

    def admin_receipts_summary(self, *, last: int = 20) -> dict[str, Any]:
        """Return non-private receipts plus counts of private receipts and refusal overflow."""
        if type(last) is not int or last < 1:
            raise Invalid()
        with self._tx(commit=False) as conn:
            rows = list(
                reversed(
                    conn.execute(
                        """
                        SELECT id, time_s, ref, person, caller, method,
                               connection, operation, outcome, reason
                        FROM receipts
                        WHERE is_private = 0
                        ORDER BY id DESC
                        LIMIT ?
                        """,
                        (last,),
                    ).fetchall()
                )
            )
            priv_row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM receipts WHERE is_private = 1"
            ).fetchone()
            overflow = (
                self._meta_int(conn, "refusal_overflow_total", 0) + self._pending_overflow_total
            )
            return {
                "receipts": [self._receipt_row_to_dict(r) for r in rows],
                "private_count": int(priv_row["cnt"]),
                "refusal_overflow": overflow,
            }
