"""Sealed-file safe for Licit's broker (`spec/licit.md` section 4).

Only broker-side code holds a `FileSafe`. Each slot is one ChaCha20-Poly1305
sealed JSON file under `root`, bound by associated data to its slot name and
owner. The 32-byte key lives in a separate `0600` file outside `root`.
"""

from __future__ import annotations

import os
import secrets
import stat
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from connectors.base import Denied, Unavailable

from .ports import CANARY_PREFIX, CANARY_SLOT, SafeWriter, SlotState, valid_person, valid_slot
from .wire import b64u, b64u_decode, canonical, strict_json

try:
    from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

    HAVE_CRYPTO = True
except ImportError:  # pragma: no cover - exercised only without the package
    HAVE_CRYPTO = False

SAFE_VERSION = 1
KEY_BYTES = 32
NONCE_BYTES = 12
MIN_SEALED_BYTES = 17  # >= 1 byte plaintext + 16 byte Poly1305 tag
MAX_VALUE_CHARS = 16_384
MAX_KEY_FILE_BYTES = 256
MAX_SLOT_FILE_BYTES = 128 * 1024
AAD_PREFIX = b"licit-safe-v1\n"
_ENVELOPE_KEYS = frozenset({"v", "owner", "updated_at", "nonce", "sealed"})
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


def _require_crypto() -> None:
    if not HAVE_CRYPTO:
        raise RuntimeError("install the pinned `cryptography` package")


def _aad(slot: str, owner: str | None) -> bytes:
    owner_bytes = b"" if owner is None else owner.encode("ascii")
    return AAD_PREFIX + slot.encode("ascii") + b"\n" + owner_bytes


def _valid_value(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    if not 1 <= len(value) <= MAX_VALUE_CHARS:
        return False
    if "\x00" in value:
        return False
    if "\n" in value or "\r" in value:
        return False
    return True


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    written = 0
    while written < len(view):
        n = os.write(fd, view[written:])
        if n <= 0:
            raise OSError("short write")
        written += n


def init_key_file(path: str | Path) -> None:
    """Create a new `0600` key file holding 32 random bytes as hex. Never overwrites."""
    target = Path(path)
    raw_key = secrets.token_bytes(KEY_BYTES)
    payload = raw_key.hex().encode("ascii") + b"\n"
    del raw_key
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NOFOLLOW, 0o600)
    try:
        os.fchmod(fd, 0o600)
        _write_all(fd, payload)
        os.fsync(fd)
    finally:
        del payload
        os.close(fd)


def _prepare_root_and_aead(root: str | Path, key_file: str | Path) -> tuple[Path, Any]:
    _require_crypto()
    if not isinstance(root, (str, Path)) or not str(root):
        raise ValueError("root path must be non-empty")
    if not isinstance(key_file, (str, Path)) or not str(key_file):
        raise ValueError("key file path must be non-empty")

    root_path = Path(root)
    key_path = Path(key_file)
    if root_path.is_symlink():
        raise ValueError("safe root must not be a symlink")
    if key_path.is_symlink():
        raise ValueError("key file must not be a symlink")

    root_resolved = root_path.resolve()
    key_resolved = key_path.resolve()
    if key_resolved == root_resolved or key_resolved.is_relative_to(root_resolved):
        raise ValueError("key file must not be inside safe root")

    # Open the key file without following symlinks and verify mode on the open fd.
    try:
        fd = os.open(key_path, os.O_RDONLY | _NOFOLLOW)
    except OSError as exc:
        raise PermissionError("cannot open key file") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("key file must be a regular file")
        if stat.S_IMODE(st.st_mode) not in (0o400, 0o600):
            raise PermissionError("key file mode must be 0400 or 0600")
        raw = os.read(fd, MAX_KEY_FILE_BYTES + 1)
    finally:
        os.close(fd)

    if len(raw) > MAX_KEY_FILE_BYTES:
        del raw
        raise ValueError("invalid key file")
    try:
        key_bytes = bytes.fromhex(raw.decode("ascii").strip())
    except (UnicodeDecodeError, ValueError):
        del raw
        raise ValueError("invalid key file") from None
    del raw
    if len(key_bytes) != KEY_BYTES:
        del key_bytes
        raise ValueError("invalid key file")
    aead = ChaCha20Poly1305(key_bytes)
    del key_bytes

    if not root_path.exists():
        _mkdir_0700(root_path)

    try:
        dir_fd = os.open(root_path, os.O_RDONLY | _NOFOLLOW | _O_DIRECTORY)
    except NotADirectoryError:
        raise ValueError("safe root must be a directory") from None
    except OSError as exc:
        if root_path.is_symlink():
            raise ValueError("safe root must not be a symlink") from None
        raise PermissionError("cannot open safe root") from exc
    try:
        dir_st = os.fstat(dir_fd)
        if not stat.S_ISDIR(dir_st.st_mode):
            raise ValueError("safe root must be a directory")
        if stat.S_IMODE(dir_st.st_mode) & 0o077:
            raise PermissionError("safe root must not be accessible by group or others")
    finally:
        os.close(dir_fd)

    return root_path.resolve(), aead


def _read_envelope(path: Path) -> tuple[str | None, int, bytes, bytes]:
    """Read and strictly parse one `.sealed` file. Raises `FileNotFoundError` or `Unavailable`."""
    try:
        fd = os.open(path, os.O_RDONLY | _NOFOLLOW)
    except FileNotFoundError:
        raise
    except OSError:
        raise Unavailable("Unavailable") from None

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise Unavailable("Unavailable")
        if stat.S_IMODE(st.st_mode) & 0o077:
            raise Unavailable("Unavailable")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 8192)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_SLOT_FILE_BYTES:
                raise Unavailable("Unavailable")
            chunks.append(chunk)
        raw = b"".join(chunks)
    except OSError:
        raise Unavailable("Unavailable") from None
    finally:
        os.close(fd)

    try:
        obj = strict_json(raw)
    except ValueError:
        raise Unavailable("Unavailable") from None
    if not isinstance(obj, dict) or set(obj) != _ENVELOPE_KEYS:
        raise Unavailable("Unavailable")

    version = obj["v"]
    owner = obj["owner"]
    updated_at = obj["updated_at"]
    if type(version) is not int or version != SAFE_VERSION:
        raise Unavailable("Unavailable")
    if owner is not None and not valid_person(owner):
        raise Unavailable("Unavailable")
    if type(updated_at) is not int or updated_at <= 0:
        raise Unavailable("Unavailable")

    try:
        nonce = b64u_decode(obj["nonce"], max_len=32)
        sealed = b64u_decode(obj["sealed"], max_len=MAX_SLOT_FILE_BYTES)
    except ValueError:
        raise Unavailable("Unavailable") from None

    if len(nonce) != NONCE_BYTES or len(sealed) < MIN_SEALED_BYTES:
        raise Unavailable("Unavailable")

    return owner, updated_at, nonce, sealed


class FileSafe:
    """Read-only view of a sealed-file safe. Implements `ports.Safe`."""

    __slots__ = ("_root", "_aead")

    def __init__(self, root: str | Path, key_file: str | Path) -> None:
        self._root, self._aead = _prepare_root_and_aead(root, key_file)

    def __repr__(self) -> str:
        return f"FileSafe(root={str(self._root)!r})"

    def __str__(self) -> str:
        return repr(self)

    def _slot_path(self, slot: str) -> Path:
        return self._root / f"{slot}.sealed"

    def read(self, slot: str, *, owner: str | None = None) -> str:
        if not valid_slot(slot):
            raise Denied()
        if owner is not None and not valid_person(owner):
            raise Unavailable("Unavailable")
        try:
            file_owner, _updated_at, nonce, sealed = _read_envelope(self._slot_path(slot))
        except FileNotFoundError:
            raise Unavailable("Unavailable") from None
        if file_owner != owner:
            raise Unavailable("Unavailable")
        try:
            plaintext = self._aead.decrypt(nonce, sealed, _aad(slot, owner))
        except Exception:  # noqa: BLE001 - fail closed on any AEAD verification failure
            raise Unavailable("Unavailable") from None
        try:
            text = plaintext.decode("utf-8")
        except UnicodeDecodeError:
            raise Unavailable("Unavailable") from None
        finally:
            del plaintext
        if not _valid_value(text):
            del text
            raise Unavailable("Unavailable")
        return text

    def describe(self, slot: str) -> SlotState:
        if not valid_slot(slot):
            raise ValueError("bad slot name")
        try:
            owner, updated_at, nonce, sealed = _read_envelope(self._slot_path(slot))
        except FileNotFoundError:
            return SlotState(slot=slot, is_set=False, owner=None, updated_at=None)
        plaintext: bytes | None = None
        try:
            plaintext = self._aead.decrypt(nonce, sealed, _aad(slot, owner))
        except Exception:  # noqa: BLE001 - fail closed on any AEAD verification failure
            raise Unavailable("Unavailable") from None
        finally:
            del plaintext
        return SlotState(slot=slot, is_set=True, owner=owner, updated_at=updated_at)

    def list_slots(self) -> list[SlotState]:
        """Describe every slot currently on disk, sorted by slot name. Never returns values."""
        states: list[SlotState] = []
        for entry in sorted(self._root.iterdir(), key=lambda p: p.name):
            if not entry.name.endswith(".sealed") or entry.is_symlink():
                continue
            slot = entry.name[: -len(".sealed")]
            if not valid_slot(slot):
                continue
            try:
                states.append(self.describe(slot))
            except Unavailable:
                states.append(SlotState(slot=slot, is_set=False, owner=None, updated_at=None))
        return states


class FileSafeWriter:
    """Write-only handle to a sealed-file safe. Implements `ports.SafeWriter`."""

    __slots__ = ("_root", "_aead", "_clock")

    def __init__(
        self,
        root: str | Path,
        key_file: str | Path,
        *,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if not callable(clock):
            raise TypeError("clock must be callable")
        self._root, self._aead = _prepare_root_and_aead(root, key_file)
        self._clock = clock

    def __repr__(self) -> str:
        return f"FileSafeWriter(root={str(self._root)!r})"

    def __str__(self) -> str:
        return repr(self)

    def _slot_path(self, slot: str) -> Path:
        return self._root / f"{slot}.sealed"

    def put(self, slot: str, value: str, *, owner: str | None = None) -> None:
        if not valid_slot(slot):
            raise ValueError("bad slot name")
        if owner is not None and not valid_person(owner):
            raise ValueError("bad owner")
        if not _valid_value(value):
            raise ValueError("invalid slot value")

        updated_at = int(self._clock())
        if updated_at <= 0:
            raise ValueError("clock returned non-positive timestamp")

        nonce = secrets.token_bytes(NONCE_BYTES)
        plaintext = value.encode("utf-8")
        try:
            sealed = self._aead.encrypt(nonce, plaintext, _aad(slot, owner))
        finally:
            del plaintext

        payload = (
            canonical(
                {
                    "v": SAFE_VERSION,
                    "owner": owner,
                    "updated_at": updated_at,
                    "nonce": b64u(nonce),
                    "sealed": b64u(sealed),
                }
            )
            + b"\n"
        )

        target = self._slot_path(slot)
        tmp = self._root / f".tmp.{slot}.{secrets.token_hex(8)}"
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
            os.replace(tmp, target)
        except BaseException:
            try:
                tmp.unlink()
            except OSError:
                pass
            raise

    def delete(self, slot: str) -> None:
        if not valid_slot(slot):
            raise ValueError("bad slot name")
        target = self._slot_path(slot)
        if target.is_symlink():
            raise ValueError("slot path must not be a symlink")
        try:
            target.unlink()
        except FileNotFoundError:
            pass


def plant_canary(writer: SafeWriter) -> None:
    """Plant a random non-credential canary in `CANARY_SLOT` for check 1."""
    if not isinstance(writer, SafeWriter):
        raise TypeError("writer must implement SafeWriter")
    canary = CANARY_PREFIX + secrets.token_hex(16)
    writer.put(CANARY_SLOT, canary)
