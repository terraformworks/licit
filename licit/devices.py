"""Device pairing and request verification for the Licit front.

Inferred · Builder C1, 16 Dec 2026 (revised after design review F-06, F-13, F-15).

Uses `licit.signing` and `licit.wire` only; never imports `cryptography`
directly. Pairing codes are 8 characters from an alphabet without look-alikes
(`XXXX-XXXX`), single use, expire after 10 minutes, cap at 20 waiting pairings,
refuse already-approved or already-waiting device ids without replacing rows,
and lock out approvals for 1 minute after 5 wrong tries. `DeviceVerifier`
implements `ports.CallerVerifier` using `wire.verify_request` (with origin
binding) and durable SQLite nonce claims held past `VerifiedRequest.hold_until`.
"""

from __future__ import annotations

import hashlib
import secrets
import threading
import time
import weakref
from collections.abc import Callable, Collection, Sequence
from typing import Any

from connectors.base import Unavailable
from core.control import RateLimiter

from . import ports, signing, wire
from .store import LicitStore, valid_caller_name, valid_person_name

# 31 characters: digits 2-9 and uppercase A-Z without 0/O or 1/I/L.
PAIRING_ALPHABET = "23456789ABCDEFGHJKMNPQRSTUVWXYZ"
PAIRING_CODE_LEN = 8
PAIRING_TTL_S = 600
MAX_PENDING_PAIRINGS = 20
MAX_WRONG_APPROVALS = 5
MAX_GLOBAL_WRONG_APPROVALS = 25
APPROVAL_LOCKOUT_S = 60
MAX_LABEL_LEN = 64

DEFAULT_MAX_NONCES = 10_000
DEFAULT_MAX_PENDING_NONCES = 500
DEFAULT_PAIR_RATE_REQUESTS = 25
DEFAULT_PAIR_RATE_WINDOW_S = 60.0

_STORE_LIMITERS: weakref.WeakKeyDictionary[LicitStore, RateLimiter] = weakref.WeakKeyDictionary()
_LIMITER_LOCK = threading.Lock()


class PairingError(ValueError):
    """Base error for pairing failures."""


class PairingRateLimited(PairingError):
    """Too many pairing starts in the current window."""


class PairingFull(PairingError):
    """The waiting pairing queue is at capacity."""


class PairingLocked(PairingError):
    """Pairing approvals are temporarily locked after repeated wrong codes."""


class PairingInvalidCode(PairingError):
    """The pairing code is unknown, expired, or already used."""


def _default_limiter_for(store: LicitStore, clock: Callable[[], float]) -> RateLimiter:
    with _LIMITER_LOCK:
        limiter = _STORE_LIMITERS.get(store)
        if limiter is None:
            limiter = RateLimiter(
                max_requests=DEFAULT_PAIR_RATE_REQUESTS,
                window_seconds=DEFAULT_PAIR_RATE_WINDOW_S,
                clock=clock,
            )
            _STORE_LIMITERS[store] = limiter
        return limiter


def _normalize_origins(origins: Collection[str]) -> tuple[str, ...]:
    if isinstance(origins, (str, bytes)) or not isinstance(origins, Collection) or not origins:
        raise ValueError("origins must be a non-empty collection of http(s) origins")
    out: list[str] = []
    for item in origins:
        norm = wire.normalize_origin(item)
        if norm not in out:
            out.append(norm)
    return tuple(out)


def _generate_code() -> tuple[str, str]:
    raw = "".join(secrets.choice(PAIRING_ALPHABET) for _ in range(PAIRING_CODE_LEN))
    formatted = f"{raw[:4]}-{raw[4:]}"
    code_hash = hashlib.sha256(raw.encode("ascii")).hexdigest()
    return formatted, code_hash


def _normalize_code_hash(code: Any) -> str | None:
    if not isinstance(code, str):
        return None
    cleaned = code.strip().upper().replace("-", "").replace(" ", "")
    if len(cleaned) != PAIRING_CODE_LEN:
        return None
    if not all(ch in PAIRING_ALPHABET for ch in cleaned):
        return None
    return hashlib.sha256(cleaned.encode("ascii")).hexdigest()


def _validate_label(label: Any) -> str:
    if not isinstance(label, str):
        raise PairingError("label must be a string")
    cleaned = label.strip()
    if not cleaned or len(cleaned) > MAX_LABEL_LEN:
        raise PairingError("label must be 1 to 64 characters")
    if not all(ch.isprintable() and ch not in "\r\n\t" for ch in cleaned):
        raise PairingError("label contains unsafe characters")
    return cleaned


def start_pairing(
    store: LicitStore,
    public_key: bytes,
    label: str,
    *,
    clock: Callable[[], float] = time.time,
    rate_limiter: RateLimiter | None = None,
) -> tuple[str, str]:
    """Start a device pairing and return `(device_id, code)`."""
    if not isinstance(store, LicitStore):
        raise TypeError("store must be a LicitStore")
    if not callable(clock):
        raise TypeError("clock must be callable")

    limiter = rate_limiter if rate_limiter is not None else _default_limiter_for(store, clock)
    if not limiter.allow("pair_start"):
        raise PairingRateLimited("too many pairing requests")

    if not isinstance(public_key, (bytes, bytearray)) or len(public_key) != signing.PUBLIC_KEY_BYTES:
        raise PairingError("public_key must be 32 bytes")
    pub_bytes = bytes(public_key)
    clean_label = _validate_label(label)
    device_id = signing.key_id(pub_bytes)
    now = max(1, int(clock()))

    code, code_hash = _generate_code()
    status = store._create_pairing_tx(
        device_id=device_id,
        public_key=pub_bytes,
        label=clean_label,
        code_hash=code_hash,
        now=now,
        ttl_s=PAIRING_TTL_S,
        max_pending=MAX_PENDING_PAIRINGS,
    )
    if status == "already_paired":
        raise PairingError("device is already paired")
    if status == "already_waiting":
        raise PairingError("device is already waiting for approval")
    if status == "full":
        raise PairingFull("too many waiting pairings")
    return device_id, code


def approve(
    store: LicitStore,
    code: str,
    person: str,
    caller_name: str,
    *,
    clock: Callable[[], float] = time.time,
) -> dict[str, Any]:
    """Approve a waiting pairing code for `(person, caller_name)`."""
    if not isinstance(store, LicitStore):
        raise TypeError("store must be a LicitStore")
    if not callable(clock):
        raise TypeError("clock must be callable")
    if not valid_person_name(person):
        raise ValueError("bad person name")
    if not valid_caller_name(caller_name):
        raise ValueError("bad caller name")

    code_hash = _normalize_code_hash(code)
    now = max(1, int(clock()))
    status, device_id = store._approve_pairing_tx(
        code_hash=code_hash,
        person=person,
        caller_name=caller_name,
        now=now,
        max_failures=MAX_WRONG_APPROVALS,
        lockout_s=APPROVAL_LOCKOUT_S,
        max_global_failures=MAX_GLOBAL_WRONG_APPROVALS,
    )
    if status == "locked":
        raise PairingLocked("approvals temporarily locked")
    if status == "invalid":
        raise PairingInvalidCode("invalid or expired pairing code")
    if status == "bad_person":
        raise ValueError(f"unknown person: {person}")
    if status == "caller_exists":
        raise ValueError(f"caller already exists: {person}/{caller_name}")
    assert device_id is not None
    return {"device_id": device_id, "person": person, "caller": caller_name}


class DeviceVerifier:
    """`ports.CallerVerifier` for device-signed HTTP requests.

    Verifies Ed25519 request signatures via `licit.wire.verify_request` against
    the front's configured `origins` and claims `(device, nonce)` durably in
    `LicitStore` until the clock is past `VerifiedRequest.hold_until`.
    """

    def __init__(
        self,
        store: LicitStore,
        clock: Callable[[], float] = time.time,
        *,
        origins: Collection[str] | None = None,
        max_nonces: int = DEFAULT_MAX_NONCES,
        max_pending_nonces: int = DEFAULT_MAX_PENDING_NONCES,
    ) -> None:
        if not isinstance(store, LicitStore):
            raise TypeError("store must be a LicitStore")
        if not callable(clock):
            raise TypeError("clock must be callable")
        if type(max_nonces) is not int or max_nonces <= 0:
            raise ValueError("max_nonces must be a positive integer")
        if type(max_pending_nonces) is not int or max_pending_nonces <= 0:
            raise ValueError("max_pending_nonces must be a positive integer")

        self._store = store
        self._clock = clock
        self._max_nonces = max_nonces
        self._max_pending_nonces = max_pending_nonces
        self._origins: tuple[str, ...] | None = (
            None if origins is None else _normalize_origins(origins)
        )
        self._lock = threading.Lock()
        self._local = threading.local()

    @property
    def origins(self) -> tuple[str, ...] | None:
        with self._lock:
            return self._origins

    def set_origins(self, origins: Collection[str]) -> None:
        normalized = _normalize_origins(origins)
        with self._lock:
            self._origins = normalized

    def last_reason(self) -> str | None:
        """Masked refusal reason from the current thread's most recent check."""
        return getattr(self._local, "last_reason", None)

    def _verify_inner(
        self, request: ports.Request, *, allow_pending: bool
    ) -> tuple[str, str] | None:
        """Verify signature and durably claim nonce. Returns `(device_id, state)` or None."""
        self._local.last_reason = None
        if not isinstance(request, ports.Request):
            self._local.last_reason = "malformed"
            return None

        with self._lock:
            active_origins = self._origins
        if not active_origins:
            self._local.last_reason = "malformed"
            return None

        try:
            now = int(float(self._clock()))
            if now <= 0:
                self._local.last_reason = "expired"
                return None
            headers: dict[str, str | Sequence[str]] = {}
            for raw_k, raw_v in request.headers.items():
                if not isinstance(raw_k, str):
                    self._local.last_reason = "malformed"
                    return None
                k = raw_k.lower()
                if k in headers:
                    if k.startswith("licit-"):
                        self._local.last_reason = "malformed"
                        return None
                    prev = headers[k]
                    prev_list = [prev] if isinstance(prev, str) else list(prev)
                    add_list = [raw_v] if isinstance(raw_v, str) else list(raw_v)
                    headers[k] = prev_list + add_list
                else:
                    headers[k] = raw_v
        except Exception:  # noqa: BLE001 - verifier must never raise
            self._local.last_reason = "malformed"
            return None

        # F-13: reject any repeated licit-* header before verifying.
        for k, v in headers.items():
            if (
                k.startswith("licit-")
                and not isinstance(v, str)
                and not (isinstance(v, Sequence) and len(v) == 1 and isinstance(v[0], str))
            ):
                self._local.last_reason = "malformed"
                return None

        lookup_state = "unknown"

        def _public_key_for(device_id: str) -> bytes | None:
            nonlocal lookup_state
            state, pub = self._store.get_device_state(device_id, now=now)
            lookup_state = state
            if state in ("active", "stopped"):
                return pub
            if allow_pending and state == "pending":
                return pub
            return None

        try:
            verified = wire.verify_request(
                headers,
                method=request.method,
                path=request.path,
                body=request.body,
                public_key_for=_public_key_for,
                origins=active_origins,
                now=now,
            )
        except Unavailable:
            self._local.last_reason = "unavailable"
            return None
        except wire.Refused as exc:
            if exc.reason == "unknown_key":
                if lookup_state == "pending":
                    self._local.last_reason = "unapproved"
                else:
                    self._local.last_reason = "unknown_key"
            else:
                self._local.last_reason = exc.reason
            return None
        except Exception:  # noqa: BLE001 - verifier must never raise
            self._local.last_reason = "malformed"
            return None

        nonce_pool = "pending" if lookup_state == "pending" else "approved"
        nonce_cap = self._max_pending_nonces if nonce_pool == "pending" else self._max_nonces
        try:
            nonce_err = self._store.claim_device_nonce(
                verified.device,
                verified.nonce,
                hold_until=verified.hold_until,
                now=now,
                max_nonces=nonce_cap,
                pool=nonce_pool,
            )
        except Unavailable:
            self._local.last_reason = "unavailable"
            return None
        except Exception:  # noqa: BLE001 - fail closed if SQLite fails
            self._local.last_reason = "malformed"
            return None

        if nonce_err is not None:
            self._local.last_reason = nonce_err
            return None

        return verified.device, lookup_state

    def verify(self, request: ports.Request) -> ports.Caller | None:
        """Verify an approved device request (gates enforce stops). Never raises."""
        try:
            checked = self._verify_inner(request, allow_pending=False)
            if checked is None:
                return None
            device_id, _ = checked
            return ports.Caller(kind="device", key=device_id)
        except Exception:  # noqa: BLE001 - verifier must never raise
            self._local.last_reason = "malformed"
            return None

    def verify_pairing_status(self, request: ports.Request) -> bool | None:
        """Verify a device-signed `/pair/status` request. Never raises."""
        try:
            checked = self._verify_inner(request, allow_pending=True)
            if checked is None:
                return None
            _, state = checked
            if state == "stopped":
                self._local.last_reason = "stopped"
                return None
            return state == "active"
        except Exception:  # noqa: BLE001 - verifier must never raise
            self._local.last_reason = "malformed"
            return None
