"""SQLite claim-once ledger and masked receipt log for an engine.

Inferred · Builder B1, 16 Dec 2026.

Each engine owns one 0600 SQLite file. It records claimed frame refs across
threads and restarts, and appends bounded content-free receipts for refusals
and operations. It never stores arguments, payloads, results or signatures.
"""

from __future__ import annotations

import math
import os
import re
import sqlite3
import stat
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from . import signing, wire

KEEP_AFTER_EXP_S = 60
DEFAULT_MAX_RECEIPTS = 50_000
DEFAULT_MAX_REFUSALS_PER_MINUTE = 600
DEFAULT_PENDING_FLUSH_S = 1.0
_DEFAULT_LOADED_KEEP_FOR_S = wire.MAX_FRAME_AGE_S + wire.CLOCK_SKEW_S + KEEP_AFTER_EXP_S
OUTCOMES = frozenset({"ok", "denied", "invalid", "unavailable"})
_SAFE_KID_RE = re.compile(r"^[0-9a-zA-Z_-]{1,%d}$" % max(64, signing.KEY_ID_HEX))
MAX_FIELD_LEN = 128
_MAX_FIELD_LEN = MAX_FIELD_LEN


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
        mono_clock: Callable[[], float] = time.monotonic,
        pending_flush_s: float = DEFAULT_PENDING_FLUSH_S,
    ) -> None:
        if not isinstance(path, (str, Path)):
            raise ValueError("ledger path must be a path")
        raw = str(path)
        if not raw.strip() or raw == ":memory:" or raw.startswith("file:"):
            raise ValueError("ledger path must be a regular file path")
        _check_positive_int(max_receipts, "max_receipts")
        _check_positive_int(max_refusals_per_minute, "max_refusals_per_minute")
        if not callable(mono_clock):
            raise ValueError("mono_clock must be callable")
        if (
            isinstance(pending_flush_s, bool)
            or not isinstance(pending_flush_s, (int, float))
            or not math.isfinite(pending_flush_s)
            or pending_flush_s <= 0
        ):
            raise ValueError("pending_flush_s must be a positive finite number")

        target = Path(raw)
        _open_or_verify_file(target)

        self._path = target
        self._max_receipts = max_receipts
        self._max_refusals_per_minute = max_refusals_per_minute
        self._mono_clock = mono_clock
        self._mono_start = float(mono_clock())
        self._pending_flush_s = float(pending_flush_s)
        self._lock = threading.Lock()
        self._conn: sqlite3.Connection | None = None
        self._mono_keep_until: dict[str, float] = {}
        self._refusal_minute: int | None = None
        self._refusal_bucket_counts: dict[tuple[str, bool], int] = {}
        self._pending_refusals: dict[str, int] = {}
        self._last_flush_mono = self._mono_start
        self._flush_timer: threading.Timer | None = None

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
                    f"""
                    CREATE TABLE IF NOT EXISTS claims (
                        ref TEXT PRIMARY KEY,
                        exp INTEGER NOT NULL,
                        keep_until INTEGER NOT NULL,
                        keep_for INTEGER NOT NULL DEFAULT {_DEFAULT_LOADED_KEEP_FOR_S}
                    )
                    """
                )
                claim_cols = {
                    row[1] for row in conn.execute("PRAGMA table_info(claims)").fetchall()
                }
                if "keep_for" not in claim_cols:
                    conn.execute(
                        f"ALTER TABLE claims ADD COLUMN keep_for INTEGER NOT NULL DEFAULT {_DEFAULT_LOADED_KEEP_FOR_S}"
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
                    "CREATE INDEX IF NOT EXISTS idx_receipts_kind_seq ON receipts(kind, seq)"
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS refusal_counts (
                        reason TEXT PRIMARY KEY,
                        total INTEGER NOT NULL
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS meta (
                        k TEXT PRIMARY KEY,
                        v INTEGER NOT NULL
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
                for kind in ("op", "refusal"):
                    meta_key = self._meta_row_key(kind)
                    row = conn.execute(
                        "SELECT COUNT(*) FROM receipts WHERE kind = ?", (kind,)
                    ).fetchone()
                    count = int(row[0]) if row is not None else 0
                    conn.execute(
                        """
                        INSERT INTO meta (k, v) VALUES (?, ?)
                        ON CONFLICT(k) DO UPDATE SET v = excluded.v
                        """,
                        (meta_key, count),
                    )
                    self._trim_kind_locked(conn, kind, inserted=0)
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

    @staticmethod
    def _meta_row_key(kind: str) -> str:
        return "op_rows" if kind == "op" else "refusal_rows"

    def _trim_kind_locked(self, conn: sqlite3.Connection, kind: str, *, inserted: int) -> None:
        meta_key = self._meta_row_key(kind)
        row = conn.execute("SELECT v FROM meta WHERE k = ?", (meta_key,)).fetchone()
        if row is None:
            cnt = conn.execute("SELECT COUNT(*) FROM receipts WHERE kind = ?", (kind,)).fetchone()
            total = int(cnt[0]) if cnt is not None else 0
        else:
            total = int(row[0]) + inserted
        if total > self._max_receipts:
            excess = total - self._max_receipts
            cur = conn.execute(
                """
                DELETE FROM receipts
                WHERE seq IN (
                    SELECT seq FROM receipts WHERE kind = ? ORDER BY seq ASC LIMIT ?
                )
                """,
                (kind, excess),
            )
            total = max(0, total - cur.rowcount)
        conn.execute(
            """
            INSERT INTO meta (k, v) VALUES (?, ?)
            ON CONFLICT(k) DO UPDATE SET v = excluded.v
            """,
            (meta_key, total),
        )

    def _cancel_flush_timer_locked(self) -> None:
        timer = self._flush_timer
        if timer is not None:
            self._flush_timer = None
            timer.cancel()

    def _arm_flush_timer_locked(self, mono_now: float) -> None:
        if self._flush_timer is not None:
            return
        elapsed = max(0.0, mono_now - self._last_flush_mono)
        delay = max(0.01, self._pending_flush_s - elapsed)
        timer = threading.Timer(delay, self._background_flush)
        timer.daemon = True
        self._flush_timer = timer
        timer.start()

    def _background_flush(self) -> None:
        with self._lock:
            self._flush_timer = None
            conn = self._conn
            if conn is None or not self._pending_refusals:
                return
            try:
                self._flush_pending_tx_locked(conn)
            except sqlite3.Error:
                return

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
            self._cancel_flush_timer_locked()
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
        self._cancel_flush_timer_locked()
        self._last_flush_mono = float(self._mono_clock())

    def close(self) -> None:
        with self._lock:
            self._cancel_flush_timer_locked()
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
        """Atomically record `ref`. True on first claim, False on replay or expired."""
        _check_short_text(ref, "ref")
        _check_positive_int(exp, "exp")
        _check_positive_int(now, "now")

        with self._lock:
            conn = self._conn_or_raise()
            if now >= exp:
                return False
            mono_now = float(self._mono_clock())
            keep_until = exp + KEEP_AFTER_EXP_S
            keep_for = (exp - now) + KEEP_AFTER_EXP_S
            to_delete: list[str] = []
            try:
                conn.execute("BEGIN IMMEDIATE")
                try:
                    candidates = conn.execute(
                        "SELECT ref, keep_for FROM claims WHERE keep_until < ?", (now,)
                    ).fetchall()
                    for c_ref, c_keep_for in candidates:
                        mono_exp = self._mono_keep_until.get(c_ref)
                        if mono_exp is None:
                            mono_exp = self._mono_start + float(
                                max(int(c_keep_for), KEEP_AFTER_EXP_S)
                            )
                        if mono_now > mono_exp:
                            to_delete.append(str(c_ref))
                    for i in range(0, len(to_delete), 500):
                        chunk = to_delete[i : i + 500]
                        placeholders = ",".join("?" for _ in chunk)
                        conn.execute(
                            f"DELETE FROM claims WHERE ref IN ({placeholders})", chunk
                        )
                    cur = conn.execute(
                        """
                        INSERT OR IGNORE INTO claims (ref, exp, keep_until, keep_for)
                        VALUES (?, ?, ?, ?)
                        """,
                        (ref, exp, keep_until, keep_for),
                    )
                    claimed = cur.rowcount == 1
                    conn.execute("COMMIT")
                except Exception:
                    try:
                        conn.execute("ROLLBACK")
                    except sqlite3.Error:
                        pass
                    raise
            except sqlite3.Error:
                raise LedgerUnavailable("ledger unavailable") from None
            for c_ref in to_delete:
                self._mono_keep_until.pop(c_ref, None)
            if claimed:
                self._mono_keep_until[ref] = mono_now + float(keep_for)
            return claimed

    def refuse(self, reason: str, *, kid: str | None, now: int) -> None:
        """Append one masked refusal receipt, bounded per bucket and trimmed separately from ops."""
        if not isinstance(reason, str) or reason not in wire.REFUSALS:
            raise ValueError(f"unknown refusal reason: {reason!r}")
        if kid is not None and (not isinstance(kid, str) or _SAFE_KID_RE.fullmatch(kid) is None):
            raise ValueError("kid must be None or a short safe key id")
        _check_positive_int(now, "now")

        minute = now // 60
        bucket = (reason, kid is not None)
        with self._lock:
            conn = self._conn_or_raise()
            if self._refusal_minute is None or minute > self._refusal_minute:
                self._refusal_minute = minute
                self._refusal_bucket_counts.clear()

            if self._refusal_bucket_counts.get(bucket, 0) >= self._max_refusals_per_minute:
                self._pending_refusals[reason] = self._pending_refusals.get(reason, 0) + 1
                mono_now = float(self._mono_clock())
                if mono_now - self._last_flush_mono >= self._pending_flush_s:
                    try:
                        self._flush_pending_tx_locked(conn)
                    except sqlite3.Error:
                        raise LedgerUnavailable("ledger unavailable") from None
                else:
                    self._arm_flush_timer_locked(mono_now)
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
                    self._trim_kind_locked(conn, "refusal", inserted=1)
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
            self._cancel_flush_timer_locked()
            self._last_flush_mono = float(self._mono_clock())
            self._refusal_bucket_counts[bucket] = self._refusal_bucket_counts.get(bucket, 0) + 1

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
                    self._trim_kind_locked(conn, "op", inserted=1)
                    conn.execute("COMMIT")
                except Exception:
                    try:
                        conn.execute("ROLLBACK")
                    except sqlite3.Error:
                        pass
                    raise
            except sqlite3.Error:
                raise LedgerUnavailable("ledger unavailable") from None
            if self._pending_refusals:
                self._pending_refusals.clear()
                self._cancel_flush_timer_locked()
                self._last_flush_mono = float(self._mono_clock())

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
