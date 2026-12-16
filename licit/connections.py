"""Broker-side registry of `ports.Connection` records (no keys, only slot names).

Stored as a strictly parsed JSON file written atomically with mode `0600`.
Refuses duplicate connection names and two connections sharing one slot.
"""

from __future__ import annotations

import contextlib
import fcntl
import os
import secrets
import stat
import threading
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from .ports import Connection, valid_connection_name
from .wire import canonical, strict_json

REGISTRY_VERSION = 1
MAX_REGISTRY_BYTES = 512 * 1024
_TOP_KEYS = frozenset({"v", "connections"})
_ITEM_KEYS = frozenset(
    {"name", "connector", "slot", "owner", "workspace", "allowed_resources"}
)
_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)


def _mkdir_0700(path: Path) -> None:
    """Create `path` and any missing parents with mode 0700 without chmodding symlinks."""
    missing: list[Path] = []
    cur = path
    while not cur.exists():
        if cur.is_symlink():
            raise ValueError("directory path must not be a symlink")
        missing.append(cur)
        parent = cur.parent
        if parent == cur:
            break
        cur = parent
    for d in reversed(missing):
        try:
            os.mkdir(d, 0o700)
        except FileExistsError:
            if d.is_symlink():
                raise ValueError("directory path must not be a symlink") from None
            continue
        dir_fd = os.open(d, os.O_RDONLY | _NOFOLLOW | _O_DIRECTORY)
        try:
            os.fchmod(dir_fd, 0o700)
        finally:
            os.close(dir_fd)


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    written = 0
    while written < len(view):
        n = os.write(fd, view[written:])
        if n <= 0:
            raise OSError("short write")
        written += n


def _parse_registry(raw: bytes) -> dict[str, Connection]:
    if len(raw) > MAX_REGISTRY_BYTES:
        raise ValueError("connection registry too large")
    obj = strict_json(raw)
    if not isinstance(obj, dict) or set(obj) != _TOP_KEYS:
        raise ValueError("malformed connection registry")
    if type(obj["v"]) is not int or obj["v"] != REGISTRY_VERSION:
        raise ValueError("unsupported connection registry version")
    items = obj["connections"]
    if not isinstance(items, list):
        raise ValueError("malformed connections list")

    by_name: dict[str, Connection] = {}
    used_slots: set[str] = set()
    for item in items:
        if not isinstance(item, dict) or set(item) != _ITEM_KEYS:
            raise ValueError("malformed connection record")
        raw_resources = item["allowed_resources"]
        if raw_resources is None:
            allowed_resources: frozenset[str] | None = None
        else:
            if (
                not isinstance(raw_resources, list)
                or not raw_resources
                or not all(isinstance(r, str) and r.strip() for r in raw_resources)
                or len(set(raw_resources)) != len(raw_resources)
            ):
                raise ValueError("malformed allowed_resources")
            allowed_resources = frozenset(raw_resources)
        conn = Connection(
            name=item["name"],
            connector=item["connector"],
            slot=item["slot"],
            owner=item["owner"],
            workspace=item["workspace"],
            allowed_resources=allowed_resources,
        )
        if conn.name in by_name:
            raise ValueError(f"duplicate connection name: {conn.name}")
        if conn.slot in used_slots:
            raise ValueError(f"duplicate connection slot: {conn.slot}")
        by_name[conn.name] = conn
        used_slots.add(conn.slot)
    return by_name


def _serialize_registry(conns: dict[str, Connection]) -> bytes:
    records: list[dict[str, Any]] = [
        {
            "name": c.name,
            "connector": c.connector,
            "slot": c.slot,
            "owner": c.owner,
            "workspace": c.workspace,
            "allowed_resources": (
                None if c.allowed_resources is None else sorted(c.allowed_resources)
            ),
        }
        for c in sorted(conns.values(), key=lambda c: c.name)
    ]
    return canonical({"v": REGISTRY_VERSION, "connections": records}) + b"\n"


class ConnectionRegistry:
    """JSON-backed connection registry on the broker."""

    def __init__(self, path: str | Path) -> None:
        if not isinstance(path, (str, Path)) or not str(path):
            raise ValueError("registry path must be non-empty")
        target = Path(path)
        if target.is_symlink():
            raise ValueError("registry path must not be a symlink")
        self._path = target
        self._lock_path = target.with_name(f".{target.name}.lock")
        self._lock = threading.Lock()
        if self._path.exists():
            self._load_locked()

    @contextlib.contextmanager
    def _exclusive_file_lock(self) -> Iterator[None]:
        parent = self._path.parent
        _mkdir_0700(parent)
        if self._lock_path.is_symlink():
            raise ValueError("registry lock path must not be a symlink")
        try:
            fd = os.open(self._lock_path, os.O_CREAT | os.O_EXCL | os.O_RDWR | _NOFOLLOW, 0o600)
        except FileExistsError:
            try:
                fd = os.open(self._lock_path, os.O_RDWR | _NOFOLLOW)
            except OSError as exc:
                if self._lock_path.is_symlink():
                    raise ValueError("registry lock path must not be a symlink") from None
                raise PermissionError("cannot open registry lock file") from exc
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode):
                    raise ValueError("registry lock path must be a regular file")
                if stat.S_IMODE(st.st_mode) & 0o077:
                    raise PermissionError(
                        "registry lock file must not be accessible by group or others"
                    )
            except BaseException:
                os.close(fd)
                raise
        else:
            try:
                os.fchmod(fd, 0o600)
            except BaseException:
                os.close(fd)
                raise
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)

    def __repr__(self) -> str:
        return f"ConnectionRegistry(path={str(self._path)!r})"

    def _load_locked(self) -> dict[str, Connection]:
        try:
            fd = os.open(self._path, os.O_RDONLY | _NOFOLLOW)
        except FileNotFoundError:
            return {}
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise ValueError("registry path must be a regular file")
            if stat.S_IMODE(st.st_mode) & 0o077:
                raise PermissionError("registry file must not be accessible by group or others")
            chunks: list[bytes] = []
            total = 0
            while True:
                chunk = os.read(fd, 8192)
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_REGISTRY_BYTES:
                    raise ValueError("connection registry too large")
                chunks.append(chunk)
            raw = b"".join(chunks)
        finally:
            os.close(fd)
        return _parse_registry(raw)

    def _save_locked(self, conns: dict[str, Connection]) -> None:
        payload = _serialize_registry(conns)
        parent = self._path.parent
        _mkdir_0700(parent)
        tmp = parent / f".tmp.{self._path.name}.{secrets.token_hex(8)}"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NOFOLLOW, 0o600)
        try:
            os.fchmod(fd, 0o600)
            _write_all(fd, payload)
            os.fsync(fd)
        except BaseException:
            os.close(fd)
            try:
                tmp.unlink()
            except OSError:
                pass
            raise
        else:
            os.close(fd)
        try:
            os.replace(tmp, self._path)
        except BaseException:
            try:
                tmp.unlink()
            except OSError:
                pass
            raise

    def add(self, connection: Connection) -> None:
        if not isinstance(connection, Connection):
            raise TypeError("connection must be a Connection")
        with self._lock, self._exclusive_file_lock():
            conns = self._load_locked()
            if connection.name in conns:
                raise ValueError(f"connection already exists: {connection.name}")
            if any(existing.slot == connection.slot for existing in conns.values()):
                raise ValueError(f"slot already in use: {connection.slot}")
            conns[connection.name] = connection
            self._save_locked(conns)

    def remove(self, name: str) -> None:
        if not valid_connection_name(name):
            raise KeyError(name)
        with self._lock, self._exclusive_file_lock():
            conns = self._load_locked()
            if name not in conns:
                raise KeyError(name)
            del conns[name]
            self._save_locked(conns)

    def get(self, name: str) -> Connection | None:
        if not valid_connection_name(name):
            return None
        with self._lock:
            return self._load_locked().get(name)

    def all(self) -> list[Connection]:
        with self._lock:
            conns = self._load_locked()
        return sorted(conns.values(), key=lambda c: c.name)
