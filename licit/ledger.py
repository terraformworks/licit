"""SQLite claim-once ledger and masked receipt log for an engine.

Inferred · Builder B1, 16 Dec 2026.

Each engine owns one 0600 SQLite file. It records claimed frame refs across
threads and restarts, and appends bounded content-free receipts for refusals
and operations. It never stores arguments, payloads, results or signatures.
"""

from __future__ import annotations

import os
import re
import sqlite3
import stat
import threading
from pathlib import Path
from typing import Any

from . import signing, wire

KEEP_AFTER_EXP_S = 60
DEFAULT_MAX_RECEIPTS = 50_000
DEFAULT_MAX_REFUSALS_PER_MINUTE = 600
OUTCOMES = frozenset({"ok", "denied", "invalid", "unavailable"})
_SAFE_KID_RE = re.compile(r"^[0-9a-zA-Z_-]{1,%d}$" % max(64, signing.KEY_ID_HEX))
_MAX_FIELD_LEN = 128


class LedgerUnavailable(RuntimeError):
    """The ledger file could not be read or written. The server must refuse."""


def _check_positive_int(value: Any, name: str) -> int:
    if type(value) is not int or value <= 0:
        raise ValueError(f"{name} must be a positive integer")
    return value


def _check_short_text(value: Any, name: str) -> str:
    if not isinstance(value, str) or not value or len(value) > _MAX_FIELD_LEN:
        raise ValueError(f"{name} must be a non-empty string")
    return value


def _open_or_verify_file(target: Path) -> None:
    """Create a 0600 file or verify an existing regular non-symlink file is private."""
    try:
        fd = os.open(target, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        try:
            check_fd = os.open(target, flags)
        except PermissionError:
            raise
        except OSError:
            raise PermissionError("ledger path must be a regular non-symlink file") from None
        try:
            st = os.fstat(check_fd)
        finally:
            os.close(check_fd)
        if not stat.S_ISREG(st.st_mode):
            raise LedgerUnavailable("ledger path is not a regular file")
        if stat.S_IMODE(st.st_mode) & 0o077:
            raise PermissionError("ledger file must not be readable by group or others")
    except PermissionError:
        raise
    except OSError:
        raise LedgerUnavailable("ledger unavailable") from None
    else:
        os.close(fd)


class Ledger:
    """One SQLite file owned by an engine for replay claims and masked receipts."""

    def __init__(
        self,
        path: str | Path,
        *,
        max_receipts: int = DEFAULT_MAX_RECEIPTS,
        max_refusals_per_minute: int = DEFAULT_MAX_REFUSALS_PER_MINUTE,
    ) -> None:
        if not isinstance(path, (str, Path)):
            raise ValueError("ledger path must be a path")
        raw = str(path)
        if not raw.strip() or raw == ":memory:" or raw.startswith("file:"):
            raise ValueError("ledger path must be a regular file path")
        _check_positive_int(max_receipts, "max_receipts")
        _check_positive_int(max_refusals_per_minute, "max_refusals_per_minute")

        target = Path(raw)
        _open_or_verify_file(target)

        self._path = target
        self._max_receipts = max_receipts
        self._max_refusals_per_minute = max_refusals_per_minute
        self._lock = threading.Lock()
        self._conn: sqlite3.Connection | None = None
        self._refusal_minute: int | None = None
        self._refusal_minute_count = 0
        self._pending_refusals: dict[str, int] = {}

        try:
            conn = sqlite3.connect(
                str(target),
                timeout=5.0,
                isolation_level=None,
                check_same_thread=False,
            )
            conn.execute("PRAGMA busy_timeout = 5000")
            conn.execute("PRAGMA synchronous = FULL")
            conn.execute("PRAGMA journal_mode = DELETE")
            conn.execute("BEGIN IMMEDIATE")
            try:
                had_counts = (
                    conn.execute(
                        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'refusal_counts'"
                    ).fetchone()
                    is not None
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS claims (
                        ref TEXT PRIMARY KEY,
                        exp INTEGER NOT NULL,
                        keep_until INTEGER NOT NULL
                    )
                    """
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_claims_keep_until ON claims(keep_until)"
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS receipts (
                        seq INTEGER PRIMARY KEY AUTOINCREMENT,
                        kind TEXT NOT NULL,
                        ts INTEGER NOT NULL,
                        reason TEXT,
                        kid TEXT,
                        ref TEXT,
                        principal TEXT,
                        operation TEXT,
                        outcome TEXT
                    )
                    """
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_receipts_kind_reason ON receipts(kind, reason)"
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS refusal_counts (
                        reason TEXT PRIMARY KEY,
                        total INTEGER NOT NULL
                    )
                    """
                )
                if not had_counts:
                    conn.execute(
                        """
                        INSERT INTO refusal_counts (reason, total)
                        SELECT reason, COUNT(*) FROM receipts
                        WHERE kind = 'refusal' AND reason IS NOT NULL
                        GROUP BY reason
                        """
                    )
                self._trim_receipts_locked(conn)
                conn.execute("COMMIT")
            except Exception:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                conn.close()
                raise
            self._conn = conn
        except sqlite3.Error:
            raise LedgerUnavailable("ledger unavailable") from None

    def __repr__(self) -> str:
        return f"Ledger(name={self._path.name!r})"

    def __enter__(self) -> Ledger:
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()

    def _trim_receipts_locked(self, conn: sqlite3.Connection) -> None:
        row = conn.execute(
            "SELECT seq FROM receipts ORDER BY seq DESC LIMIT 1 OFFSET ?",
            (self._max_receipts - 1,),
        ).fetchone()
        if row is not None:
            conn.execute("DELETE FROM receipts WHERE seq < ?", (row[0],))

    def _add_counts_locked(self, conn: sqlite3.Connection, deltas: dict[str, int]) -> None:
        for reason, delta in deltas.items():
            if delta > 0:
                conn.execute(
                    """
                    INSERT INTO refusal_counts (reason, total) VALUES (?, ?)
                    ON CONFLICT(reason) DO UPDATE SET total = total + excluded.total
                    """,
                    (reason, delta),
                )

    def _flush_pending_tx_locked(self, conn: sqlite3.Connection) -> None:
        if not self._pending_refusals:
            return
        conn.execute("BEGIN IMMEDIATE")
        try:
            self._add_counts_locked(conn, self._pending_refusals)
            conn.execute("COMMIT")
        except Exception:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise
        self._pending_refusals.clear()

    def close(self) -> None:
        with self._lock:
            conn = self._conn
            self._conn = None
            if conn is not None:
                try:
                    self._flush_pending_tx_locked(conn)
                except sqlite3.Error:
                    pass
                try:
                    conn.close()
                except sqlite3.Error:
                    pass

    def _conn_or_raise(self) -> sqlite3.Connection:
        if self._conn is None:
            raise LedgerUnavailable("ledger is closed")
        return self._conn

    def claim(self, ref: str, exp: int, now: int) -> bool:
        """Atomically record `ref`. True on first claim, False on replay."""
        _check_short_text(ref, "ref")
        _check_positive_int(exp, "exp")
        _check_positive_int(now, "now")
        keep_until = exp + KEEP_AFTER_EXP_S

        with self._lock:
            conn = self._conn_or_raise()
            try:
                conn.execute("BEGIN IMMEDIATE")
                try:
                    conn.execute("DELETE FROM claims WHERE keep_until < ?", (now,))
                    cur = conn.execute(
                        "INSERT OR IGNORE INTO claims (ref, exp, keep_until) VALUES (?, ?, ?)",
                        (ref, exp, keep_until),
                    )
                    claimed = cur.rowcount == 1
                    conn.execute("COMMIT")
                except Exception:
                    try:
                        conn.execute("ROLLBACK")
                    except sqlite3.Error:
                        pass
                    raise
                return claimed
            except sqlite3.Error:
                raise LedgerUnavailable("ledger unavailable") from None

    def refuse(self, reason: str, *, kid: str | None, now: int) -> None:
        """Append one masked refusal receipt, bounded by per-minute and total caps."""
        if not isinstance(reason, str) or reason not in wire.REFUSALS:
            raise ValueError(f"unknown refusal reason: {reason!r}")
        if kid is not None and (not isinstance(kid, str) or _SAFE_KID_RE.fullmatch(kid) is None):
            raise ValueError("kid must be None or a short safe key id")
        _check_positive_int(now, "now")

        minute = now // 60
        with self._lock:
            conn = self._conn_or_raise()
            if self._refusal_minute != minute:
                self._refusal_minute = minute
                self._refusal_minute_count = 0

            if self._refusal_minute_count >= self._max_refusals_per_minute:
                self._pending_refusals[reason] = self._pending_refusals.get(reason, 0) + 1
                return

            deltas = dict(self._pending_refusals)
            deltas[reason] = deltas.get(reason, 0) + 1
            try:
                conn.execute("BEGIN IMMEDIATE")
                try:
                    conn.execute(
                        "INSERT INTO receipts (kind, ts, reason, kid) VALUES ('refusal', ?, ?, ?)",
                        (now, reason, kid),
                    )
                    self._add_counts_locked(conn, deltas)
                    self._trim_receipts_locked(conn)
                    conn.execute("COMMIT")
                except Exception:
                    try:
                        conn.execute("ROLLBACK")
                    except sqlite3.Error:
                        pass
                    raise
            except sqlite3.Error:
                raise LedgerUnavailable("ledger unavailable") from None
            self._pending_refusals.clear()
            self._refusal_minute_count += 1

    def record(
        self,
        ref: str,
        principal: str,
        operation: str,
        outcome: str,
        *,
        now: int,
    ) -> None:
        """Append one masked receipt for an operation that ran."""
        _check_short_text(ref, "ref")
        _check_short_text(principal, "principal")
        _check_short_text(operation, "operation")
        if not isinstance(outcome, str) or outcome not in OUTCOMES:
            raise ValueError(f"unknown outcome: {outcome!r}")
        _check_positive_int(now, "now")

        with self._lock:
            conn = self._conn_or_raise()
            try:
                conn.execute("BEGIN IMMEDIATE")
                try:
                    conn.execute(
                        """
                        INSERT INTO receipts (kind, ts, ref, principal, operation, outcome)
                        VALUES ('op', ?, ?, ?, ?, ?)
                        """,
                        (now, ref, principal, operation, outcome),
                    )
                    if self._pending_refusals:
                        self._add_counts_locked(conn, self._pending_refusals)
                    self._trim_receipts_locked(conn)
                    conn.execute("COMMIT")
                except Exception:
                    try:
                        conn.execute("ROLLBACK")
                    except sqlite3.Error:
                        pass
                    raise
            except sqlite3.Error:
                raise LedgerUnavailable("ledger unavailable") from None
            self._pending_refusals.clear()

    def counts(self) -> dict[str, int]:
        """Return total refusal counts grouped by reason."""
        with self._lock:
            conn = self._conn_or_raise()
            try:
                self._flush_pending_tx_locked(conn)
                cur = conn.execute(
                    "SELECT reason, total FROM refusal_counts WHERE total > 0"
                )
                return {str(reason): int(total) for reason, total in cur.fetchall()}
            except sqlite3.Error:
                raise LedgerUnavailable("ledger unavailable") from None

    def recent(self, n: int = 20) -> list[dict[str, Any]]:
        """Return the `n` newest masked receipts, newest first."""
        _check_positive_int(n, "n")
        with self._lock:
            conn = self._conn_or_raise()
            try:
                cur = conn.execute(
                    """
                    SELECT kind, ts, reason, kid, ref, principal, operation, outcome
                    FROM receipts
                    ORDER BY seq DESC
                    LIMIT ?
                    """,
                    (n,),
                )
                out: list[dict[str, Any]] = []
                for kind, ts, reason, kid, ref, principal, operation, outcome in cur.fetchall():
                    if kind == "refusal":
                        out.append(
                            {
                                "kind": "refusal",
                                "at": int(ts),
                                "reason": reason,
                                "kid": kid,
                            }
                        )
                    else:
                        out.append(
                            {
                                "kind": "op",
                                "at": int(ts),
                                "ref": ref,
                                "principal": principal,
                                "operation": operation,
                                "outcome": outcome,
                            }
                        )
                return out
            except sqlite3.Error:
                raise LedgerUnavailable("ledger unavailable") from None
