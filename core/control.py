"""Transport-independent control store protocol and implementations.

Inferred · Core builder (T1), 14 Dec 2026 (spec/sydney.md sections 4 and 8).
Defines the `ControlStore` protocol shared by the Unix-socket pilot (`SqliteControlStore`),
the AWS DynamoDB adapter (`aws/dynamo_control.py`, T2), and tests / HTTP probes
(`MemoryControlStore`).

All stores enforce:
- Fail-closed gate checks (`control`, `principal:<p>`, optional `client:<binding>`).
- Monotonic gate generations and grant versions: a stop followed by a lift never
  revives held operations or revoked sessions (P-24), and a grant removed or
  updated between admit and release blocks release (P-14).
- Separate durable denial receipts when `release` fails, so no operation stays
  `pending` and every withheld call has one committed receipt carrying its `ref`
  (stage A review finding 5).
- Strict allowlist receipt masking: never stores arguments, content, tokens or
  untrusted strings (P-21).
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import time
from collections import deque
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import closing, contextmanager
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Protocol, runtime_checkable
from uuid import uuid4

from connectors.base import Denied, Grant, Invalid, Unavailable

DEFAULT_PROVIDERS: frozenset[str] = frozenset({"linear", "notion", "granola"})
DEFAULT_RATE_LIMIT_REQUESTS = 60
DEFAULT_RATE_LIMIT_WINDOW_S = 60.0

ALLOWED_METHODS: frozenset[str] = frozenset(
    {"server/discover", "tools/list", "tools/call", "ping", "connect", "admin", "other"}
)
ALLOWED_OUTCOMES: frozenset[str] = frozenset(
    {"allowed", "denied", "unavailable", "invalid", "hold", "lift", "session_started"}
)
ALLOWED_REASONS: frozenset[str | None] = frozenset(
    {
        None,
        "unmapped_uid",
        "unmapped_identity",
        "stopped",
        "session_revoked",
        "no_grant",
        "grant_revoked",
        "forbidden_argument",
        "unknown_operation",
        "invalid_params",
        "header_mismatch",
        "broker_denied",
        "broker_unavailable",
        "broker_fault",
        "reply_too_large",
        "control_stop",
        "principal_stop",
        "client_stop",
        "control_lift",
        "principal_lift",
        "client_lift",
        "unsupported_version",
        "method_not_found",
        "rate_limited",
    }
)


ALLOWED_X_RECEIPT_FIELDS: frozenset[str] = frozenset({"x_cached", "x_micro_usd", "x_objects"})


def _digest(*parts: Any) -> str:
    return hashlib.sha256(json.dumps(parts, separators=(",", ":")).encode("utf-8")).hexdigest()


def args_digest(arguments: dict[str, Any]) -> str:
    """Return a content-free SHA-256 digest binding tool arguments to `OP#<ref>` (R-A)."""
    canonical = json.dumps(arguments, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def sanitize_method(method: Any) -> str:
    """Map an arbitrary RPC method string to the fixed receipt allowlist."""
    if isinstance(method, str) and method in ALLOWED_METHODS:
        return method
    return "other"


def sanitize_receipt(
    *,
    principal: str,
    method: str,
    outcome: str,
    known_principals: frozenset[str] | set[str] | None = None,
    valid_providers: frozenset[str] | set[str] | None = None,
    valid_operations: frozenset[str] | set[str] | None = None,
    binding: str | None = None,
    provider: str | None = None,
    operation: str | None = None,
    reason: str | None = None,
    ref: str | None = None,
    peer_uid: int | None = None,
    session_id: str | None = None,
    x_cached: bool | None = None,
    x_micro_usd: int | None = None,
    x_objects: int | None = None,
) -> dict[str, Any]:
    """Return a content-free masked receipt record using fixed allowlists only (P-21)."""
    safe_principal = principal if isinstance(principal, str) else "unmapped"
    if safe_principal not in ("admin", "unmapped") and (
        known_principals is not None and safe_principal not in known_principals
    ):
        safe_principal = "unmapped"

    safe_method = sanitize_method(method)
    if isinstance(provider, str) and (valid_providers is None or provider in valid_providers):
        safe_provider: str | None = provider
    else:
        safe_provider = None

    if isinstance(operation, str) and (valid_operations is None or operation in valid_operations):
        safe_operation: str | None = operation
    else:
        safe_operation = None

    safe_outcome = outcome if outcome in ALLOWED_OUTCOMES else "denied"
    safe_reason = reason if reason in ALLOWED_REASONS else None
    safe_ref = ref if isinstance(ref, str) and ref else uuid4().hex
    safe_uid = peer_uid if type(peer_uid) is int else None
    safe_session = session_id if isinstance(session_id, str) and session_id else None
    safe_binding = binding if isinstance(binding, str) and binding else None
    safe_x_cached = x_cached if type(x_cached) is bool else None
    safe_x_micro_usd = x_micro_usd if type(x_micro_usd) is int and x_micro_usd >= 0 else None
    safe_x_objects = x_objects if type(x_objects) is int and x_objects >= 0 else None

    row: dict[str, Any] = {
        "time_ns": time.time_ns(),
        "ref": safe_ref,
        "principal": safe_principal,
        "binding": safe_binding,
        "peer_uid": safe_uid,
        "session_id": safe_session,
        "method": safe_method,
        "provider": safe_provider,
        "operation": safe_operation,
        "outcome": safe_outcome,
        "reason": safe_reason,
    }
    if safe_x_cached is not None:
        row["x_cached"] = safe_x_cached
    if safe_x_micro_usd is not None:
        row["x_micro_usd"] = safe_x_micro_usd
    if safe_x_objects is not None:
        row["x_objects"] = safe_x_objects
    return row


def _identity_key(identity: Any) -> Any:
    """Convert an arbitrary transport identity into a hashable lookup key."""
    if isinstance(identity, Mapping):
        return tuple((k, _identity_key(v)) for k, v in sorted(identity.items()))
    if isinstance(identity, list):
        return tuple(_identity_key(item) for item in identity)
    return identity


@dataclass(frozen=True)
class SocketIdentity:
    """Transport identity supplied by the Unix-socket adapter from kernel peer UID."""

    peer_uid: int
    session_id: str | None = None


@dataclass(frozen=True)
class GateSnapshot:
    """Point-in-time snapshot of active gate generations and optional grant binding.

    Returned by `ControlStore.gates(principal, binding)`. Before calling `admit`
    and `release`, `Gateway` attaches `(provider, grant_version, operation)` via
    `with_grant(...)` so stores such as DynamoDB can run a single conditional
    transaction checking every gate and the grant version without an extra read.
    """

    principal: str
    binding: str
    control: int
    principal_gen: int
    binding_gen: int | None = None
    provider: str | None = None
    grant_version: int | None = None
    operation: str | None = None

    def digest(self) -> str:
        """Return a stable SHA-256 digest of the active gate generations."""
        parts: list[Any] = [
            ("control", self.control),
            (f"principal:{self.principal}", self.principal_gen),
        ]
        if self.binding_gen is not None:
            parts.append((f"client:{self.binding}", self.binding_gen))
        return _digest(*parts)

    def with_grant(
        self,
        provider: str,
        grant_version: int,
        *,
        operation: str | None = None,
    ) -> GateSnapshot:
        """Return a copy bound to one provider grant version and optional operation."""
        return replace(
            self,
            provider=provider,
            grant_version=grant_version,
            operation=operation,
        )


@dataclass(frozen=True)
class AdmittedOp:
    """Masked metadata for one admitted tool call (never holds arguments or content)."""

    provider: str
    operation: str
    grant_version: int
    args_digest: str | None = None


@runtime_checkable
class ControlStore(Protocol):
    """Transport-independent control plane contract (spec/sydney.md section 4)."""

    def resolve(self, identity: Any) -> tuple[str, str] | None:
        """Resolve a transport identity to `(principal, binding)`, or `None` if unmapped."""
        ...

    def gates(self, principal: str, binding: str) -> GateSnapshot:
        """Verify active gates for `(principal, binding)` and return their generations.

        Raises `Denied` when stopped or revoked, `Unavailable` on backend fault.
        """
        ...

    def grant(self, principal: str, provider: str) -> tuple[Grant, int] | None:
        """Return `(Grant, version)` for `(principal, provider)`, or `None` if not granted."""
        ...

    def admit(self, gen: GateSnapshot, op: AdmittedOp) -> str:
        """Record a pending operation bound to `gen` and `op`, returning its `ref`."""
        ...

    def release(self, ref: str, gen: GateSnapshot) -> None:
        """Recheck gates, grant version and pending state before releasing a result.

        Commits an `allowed` receipt on success. On denial, marks the operation
        `held` and commits its own masked `denied` receipt carrying `ref` before
        raising `Denied`.
        """
        ...

    def abort(self, ref: str, outcome: str, reason: str) -> None:
        """Mark pending `ref` as `aborted` and commit a masked receipt carrying `ref`."""
        ...

    def receipt(self, **masked: Any) -> str:
        """Commit one masked content-free receipt and return its `ref`."""
        ...

    def allow_rate(self, principal: str) -> bool:
        """Check and consume one rate-limit slot for `principal`.

        Returns `True` if allowed, `False` if rate-limited. On the first denial
        in a window, records at most one masked `denied`/`rate_limited` receipt.
        """
        ...

    def stop(self, target: str) -> None:
        """Stop `'all'`, `'<principal>'`, or `'client:<binding>'`. Raises `Denied` if unknown."""
        ...

    def lift(self, target: str) -> None:
        """Lift `'all'`, `'<principal>'`, or `'client:<binding>'`. Never revives held work (P-24)."""
        ...


class RateLimiter:
    """In-memory sliding-window request limiter keyed by principal or unmapped identity."""

    def __init__(
        self,
        *,
        max_requests: int = DEFAULT_RATE_LIMIT_REQUESTS,
        window_seconds: float = DEFAULT_RATE_LIMIT_WINDOW_S,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if max_requests < 1 or window_seconds <= 0:
            raise ValueError("Invalid rate limit configuration")
        self.max_requests = max_requests
        self.window_seconds = float(window_seconds)
        self._clock = clock
        self._lock = threading.Lock()
        self._events: dict[str, deque[float]] = {}
        self._last_receipt: dict[str, float] = {}

    def check(self, key: str) -> tuple[bool, bool]:
        """Return `(allowed, record_receipt)`. At most one receipt per key per window."""
        now = self._clock()
        cutoff = now - self.window_seconds
        with self._lock:
            bucket = self._events.setdefault(key, deque())
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if len(bucket) >= self.max_requests:
                last = self._last_receipt.get(key)
                if last is None or (now - last) >= self.window_seconds:
                    self._last_receipt[key] = now
                    return False, True
                return False, False
            bucket.append(now)
            return True, False

    def allow(self, key: str) -> bool:
        allowed, _ = self.check(key)
        return allowed


@dataclass
class _GateRow:
    active: bool = True
    generation: int = 1


@dataclass
class _GrantRow:
    grant: Grant
    version: int


@dataclass
class _PendingOpRow:
    ref: str
    principal: str
    binding: str
    provider: str
    operation: str
    grant_version: int
    gens_digest: str
    state: str
    created_ns: int


class MemoryControlStore:
    """In-memory `ControlStore` reference implementation for tests and HTTP probes."""

    def __init__(
        self,
        *,
        principals: Sequence[str] = (),
        bindings: Mapping[Any, tuple[str, str]] | None = None,
        grants: Mapping[str, Mapping[str, Grant]] | None = None,
        valid_operations: frozenset[str] | None = None,
        valid_providers: frozenset[str] | None = None,
        rate_limit_requests: int = DEFAULT_RATE_LIMIT_REQUESTS,
        rate_limit_window_s: float = DEFAULT_RATE_LIMIT_WINDOW_S,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._lock = threading.RLock()
        self._gates: dict[str, _GateRow] = {"control": _GateRow(True, 1)}
        self._bindings: dict[Any, tuple[str, str]] = {}
        self._grants: dict[tuple[str, str], _GrantRow] = {}
        self._grant_versions: dict[tuple[str, str], int] = {}
        self._pending: dict[str, _PendingOpRow] = {}
        self._pending_usage: dict[str, dict[str, Any]] = {}
        self._receipts: list[dict[str, Any]] = []
        self._revision = 0
        self._valid_operations = valid_operations
        self._explicit_providers = valid_providers
        self._known_providers: set[str] = set(valid_providers or ())
        self._rate_limiter = RateLimiter(
            max_requests=rate_limit_requests,
            window_seconds=rate_limit_window_s,
            clock=clock,
        )

        for principal in sorted(set(principals)):
            self.add_principal(principal)
        if bindings:
            for ident, (principal, binding) in bindings.items():
                self.add_binding(ident, principal, binding)
        if grants:
            for principal, provider_map in grants.items():
                self.add_principal(principal)
                for provider, grant in provider_map.items():
                    self.set_grant(principal, provider, grant)

    def add_principal(self, principal: str) -> None:
        with self._lock:
            self._gates.setdefault(f"principal:{principal}", _GateRow(True, 1))

    def add_binding(self, identity: Any, principal: str, binding: str) -> None:
        with self._lock:
            self._gates.setdefault(f"principal:{principal}", _GateRow(True, 1))
            if binding:
                self._gates.setdefault(f"client:{binding}", _GateRow(True, 1))
            self._bindings[_identity_key(identity)] = (principal, binding)

    def remove_binding(self, identity: Any) -> None:
        with self._lock:
            self._bindings.pop(_identity_key(identity), None)

    def set_grant(self, principal: str, provider: str, grant: Grant) -> int:
        if grant.principal != principal or grant.provider != provider:
            raise ValueError("Grant principal/provider mismatch")
        with self._lock:
            self._gates.setdefault(f"principal:{principal}", _GateRow(True, 1))
            key = (principal, provider)
            next_version = self._grant_versions.get(key, 0) + 1
            self._grant_versions[key] = next_version
            self._grants[key] = _GrantRow(grant=grant, version=next_version)
            if self._explicit_providers is None:
                self._known_providers.add(provider)
            self._revision += 1
            return next_version

    def revoke_grant(self, principal: str, provider: str) -> None:
        with self._lock:
            key = (principal, provider)
            if key in self._grants:
                del self._grants[key]
                self._revision += 1

    def _known_principals(self) -> frozenset[str]:
        return frozenset(
            name.split(":", 1)[1] for name in self._gates if name.startswith("principal:")
        )

    def _allowed_providers(self) -> frozenset[str]:
        if self._explicit_providers is not None:
            return self._explicit_providers
        return frozenset(self._known_providers)

    def set_pending_receipt_usage(self, ref: str, usage: Mapping[str, Any]) -> None:
        """Attach validated numeric X usage fields for a pending `ref`."""
        if not isinstance(ref, str) or not ref or not isinstance(usage, Mapping):
            return
        safe: dict[str, Any] = {}
        if type(usage.get("x_cached")) is bool:
            safe["x_cached"] = usage["x_cached"]
        if type(usage.get("x_micro_usd")) is int and usage["x_micro_usd"] >= 0:
            safe["x_micro_usd"] = usage["x_micro_usd"]
        if type(usage.get("x_objects")) is int and usage["x_objects"] >= 0:
            safe["x_objects"] = usage["x_objects"]
        if safe:
            with self._lock:
                self._pending_usage[ref] = safe

    def _append_receipt(
        self,
        *,
        principal: str,
        method: str,
        outcome: str,
        binding: str | None = None,
        provider: str | None = None,
        operation: str | None = None,
        reason: str | None = None,
        ref: str | None = None,
        peer_uid: int | None = None,
        session_id: str | None = None,
        x_cached: bool | None = None,
        x_micro_usd: int | None = None,
        x_objects: int | None = None,
    ) -> str:
        row = sanitize_receipt(
            principal=principal,
            method=method,
            outcome=outcome,
            known_principals=self._known_principals(),
            valid_providers=self._allowed_providers(),
            valid_operations=self._valid_operations,
            binding=binding,
            provider=provider,
            operation=operation,
            reason=reason,
            ref=ref,
            peer_uid=peer_uid,
            session_id=session_id,
            x_cached=x_cached,
            x_micro_usd=x_micro_usd,
            x_objects=x_objects,
        )
        row["id"] = len(self._receipts) + 1
        self._receipts.append(row)
        self._revision += 1
        return str(row["ref"])

    def resolve(self, identity: Any) -> tuple[str, str] | None:
        with self._lock:
            return self._bindings.get(_identity_key(identity))

    def _current_gates(self, principal: str, binding: str) -> GateSnapshot:
        ctrl = self._gates.get("control")
        prin = self._gates.get(f"principal:{principal}")
        if not ctrl or not ctrl.active or not prin or not prin.active:
            raise Denied()
        binding_gen: int | None = None
        if binding:
            client_gate = self._gates.get(f"client:{binding}")
            if client_gate is not None:
                if not client_gate.active:
                    raise Denied()
                binding_gen = client_gate.generation
        return GateSnapshot(
            principal=principal,
            binding=binding,
            control=ctrl.generation,
            principal_gen=prin.generation,
            binding_gen=binding_gen,
        )

    def gates(self, principal: str, binding: str) -> GateSnapshot:
        with self._lock:
            return self._current_gates(principal, binding)

    def grant(self, principal: str, provider: str) -> tuple[Grant, int] | None:
        with self._lock:
            row = self._grants.get((principal, provider))
            if row is None:
                return None
            return row.grant, row.version

    def admit(self, gen: GateSnapshot, op: AdmittedOp) -> str:
        with self._lock:
            current = self._current_gates(gen.principal, gen.binding)
            if current.digest() != gen.digest():
                raise Denied()
            grant_row = self._grants.get((gen.principal, op.provider))
            if grant_row is None or grant_row.version != op.grant_version:
                raise Denied()
            if gen.provider is not None and gen.provider != op.provider:
                raise Denied()
            if gen.grant_version is not None and gen.grant_version != op.grant_version:
                raise Denied()
            if gen.operation is not None and gen.operation != op.operation:
                raise Denied()

            ref = uuid4().hex
            self._pending[ref] = _PendingOpRow(
                ref=ref,
                principal=gen.principal,
                binding=gen.binding,
                provider=op.provider,
                operation=op.operation,
                grant_version=op.grant_version,
                gens_digest=current.digest(),
                state="pending",
                created_ns=time.time_ns(),
            )
            self._revision += 1
            return ref

    def release(self, ref: str, gen: GateSnapshot) -> None:
        with self._lock:
            row = self._pending.get(ref)
            provider = gen.provider or (row.provider if row else None)
            operation = gen.operation or (row.operation if row else None)
            deny_reason: str | None = None

            try:
                current = self._current_gates(gen.principal, gen.binding)
            except Denied:
                deny_reason = "stopped"
                current = None

            if current is not None and current.digest() != gen.digest():
                deny_reason = "stopped"

            if deny_reason is None and (
                row is None
                or row.state != "pending"
                or row.principal != gen.principal
                or row.binding != gen.binding
                or row.gens_digest != current.digest()
                or (gen.provider is not None and row.provider != gen.provider)
                or (gen.operation is not None and row.operation != gen.operation)
                or (gen.grant_version is not None and row.grant_version != gen.grant_version)
            ):
                deny_reason = "session_revoked"

            if deny_reason is None and row is not None:
                expected_version = (
                    gen.grant_version if gen.grant_version is not None else row.grant_version
                )
                grant_row = self._grants.get((row.principal, row.provider))
                if grant_row is None or grant_row.version != expected_version:
                    deny_reason = "grant_revoked"

            usage = self._pending_usage.pop(ref, {})
            if deny_reason is not None:
                if row is not None and row.state == "pending":
                    row.state = "held"
                self._append_receipt(
                    principal=gen.principal,
                    binding=gen.binding,
                    method="tools/call",
                    provider=provider,
                    operation=operation,
                    outcome="denied",
                    reason=deny_reason,
                    ref=ref,
                    x_cached=usage.get("x_cached"),
                    x_micro_usd=usage.get("x_micro_usd"),
                    x_objects=usage.get("x_objects"),
                )
                raise Denied()

            assert row is not None
            row.state = "released"
            self._append_receipt(
                principal=row.principal,
                binding=row.binding,
                method="tools/call",
                provider=row.provider,
                operation=row.operation,
                outcome="allowed",
                reason=None,
                ref=ref,
                x_cached=usage.get("x_cached"),
                x_micro_usd=usage.get("x_micro_usd"),
                x_objects=usage.get("x_objects"),
            )

    def abort(self, ref: str, outcome: str, reason: str) -> None:
        with self._lock:
            row = self._pending.get(ref)
            usage = self._pending_usage.pop(ref, {})
            if row is not None and row.state == "pending":
                row.state = "aborted"
            self._append_receipt(
                principal=row.principal if row else "unmapped",
                binding=row.binding if row else None,
                method="tools/call",
                provider=row.provider if row else None,
                operation=row.operation if row else None,
                outcome=outcome,
                reason=reason,
                ref=ref,
                x_cached=usage.get("x_cached"),
                x_micro_usd=usage.get("x_micro_usd"),
                x_objects=usage.get("x_objects"),
            )

    def receipt(self, **masked: Any) -> str:
        with self._lock:
            return self._append_receipt(
                principal=masked.get("principal", "unmapped"),
                method=masked.get("method", "other"),
                outcome=masked.get("outcome", "denied"),
                binding=masked.get("binding"),
                provider=masked.get("provider"),
                operation=masked.get("operation"),
                reason=masked.get("reason"),
                ref=masked.get("ref"),
                peer_uid=masked.get("peer_uid"),
                session_id=masked.get("session_id"),
                x_cached=masked.get("x_cached"),
                x_micro_usd=masked.get("x_micro_usd"),
                x_objects=masked.get("x_objects"),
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

    @staticmethod
    def _parse_target(target: str) -> tuple[str, str, str]:
        if target in ("all", "control"):
            return "control", "control_stop", "control_lift"
        if target.startswith("client:"):
            return target, "client_stop", "client_lift"
        if target.startswith("principal:"):
            return target, "principal_stop", "principal_lift"
        return f"principal:{target}", "principal_stop", "principal_lift"

    def stop(self, target: str) -> None:
        gate_name, stop_reason, _ = self._parse_target(target)
        with self._lock:
            gate = self._gates.get(gate_name)
            if gate is None:
                raise Denied()
            gate.active = False
            gate.generation += 1
            for row in self._pending.values():
                if row.state != "pending":
                    continue
                if gate_name in (
                    "control",
                    f"principal:{row.principal}",
                    f"client:{row.binding}",
                ):
                    row.state = "held"
            self._append_receipt(
                principal="admin",
                method="admin",
                outcome="hold",
                reason=stop_reason,
            )

    def lift(self, target: str) -> None:
        gate_name, _, lift_reason = self._parse_target(target)
        with self._lock:
            gate = self._gates.get(gate_name)
            if gate is None:
                raise Denied()
            gate.active = True
            gate.generation += 1
            self._append_receipt(
                principal="admin",
                method="admin",
                outcome="lift",
                reason=lift_reason,
            )

    def receipts(self, *, last: int | None = None) -> list[dict[str, Any]]:
        with self._lock:
            if last is not None:
                if type(last) is not int or last < 1:
                    raise Invalid()
                return [dict(row) for row in self._receipts[-last:]]
            return [dict(row) for row in self._receipts]

    def pending_states(self) -> list[dict[str, Any]]:
        with self._lock:
            return [
                {
                    "ref": row.ref,
                    "principal": row.principal,
                    "binding": row.binding,
                    "provider": row.provider,
                    "operation": row.operation,
                    "grant_version": row.grant_version,
                    "gens_digest": row.gens_digest,
                    "state": row.state,
                    "created_ns": row.created_ns,
                }
                for row in sorted(self._pending.values(), key=lambda r: r.created_ns)
            ]

    def status_snapshot(self) -> dict[str, Any]:
        with self._lock:
            ctrl = self._gates["control"]
            principals = {
                name.split(":", 1)[1]: {"active": g.active, "generation": g.generation}
                for name, g in sorted(self._gates.items())
                if name.startswith("principal:")
            }
            clients = {
                name.split(":", 1)[1]: {"active": g.active, "generation": g.generation}
                for name, g in sorted(self._gates.items())
                if name.startswith("client:")
            }
            return {
                "revision": self._revision,
                "control": {"active": ctrl.active, "generation": ctrl.generation},
                "principals": principals,
                "clients": clients,
                "pending_ops": sum(1 for r in self._pending.values() if r.state == "pending"),
                "held_ops": sum(1 for r in self._pending.values() if r.state == "held"),
                "receipt_count": len(self._receipts),
            }


def _connect_rw(path: Path) -> sqlite3.Connection:
    # Never silently recreate a missing authority file on the request path.
    db = sqlite3.connect(path.as_uri() + "?mode=rw", uri=True, isolation_level=None, timeout=5.0)
    db.row_factory = sqlite3.Row
    return db


class SqliteControlStore:
    """Fail-closed three-file SQLite `ControlStore` used by the Unix-socket pilot.

    Preserves the stage A pilot's live/witness/high-water SQLite databases and
    session-fencing behaviour while implementing the transport-independent
    `ControlStore` protocol.
    """

    def __init__(
        self,
        root: str | Path,
        *,
        valid_operations: frozenset[str] | None = None,
        valid_providers: frozenset[str] | None = None,
        grants: Any = None,
        rate_limiter: RateLimiter | None = None,
    ) -> None:
        self.root = Path(root).resolve()
        self.live = self.root / "control.sqlite"
        self.witness = self.root / "witness.sqlite"
        self.anchor = self.root / "high-water.sqlite"
        self._valid_operations = valid_operations
        self._valid_providers = (
            DEFAULT_PROVIDERS if valid_providers is None else frozenset(valid_providers)
        )
        self._grants = grants
        self._rate_limiter = rate_limiter
        self._local = threading.local()

    def bind(
        self,
        *,
        grants: Any,
        rate_limiter: RateLimiter | None = None,
        valid_providers: frozenset[str] | None = None,
    ) -> SqliteControlStore:
        """Return a view sharing the same SQLite files with grants and rate limiter attached."""
        return SqliteControlStore(
            self.root,
            valid_operations=self._valid_operations,
            valid_providers=self._valid_providers if valid_providers is None else valid_providers,
            grants=grants,
            rate_limiter=rate_limiter,
        )

    @contextmanager
    def connection_context(self, peer_uid: int | None, session_id: str | None) -> Iterator[None]:
        """Bind per-thread transport metadata (peer_uid, session_id) for one request."""
        prev = getattr(self._local, "ctx", None)
        self._local.ctx = (peer_uid, session_id)
        try:
            yield
        finally:
            self._local.ctx = prev

    def _current_ctx(self) -> tuple[int | None, str | None]:
        ctx = getattr(self._local, "ctx", None)
        if ctx is None:
            return None, None
        return ctx

    @classmethod
    def create(
        cls,
        root: str | Path,
        principals: Sequence[str],
        *,
        valid_operations: frozenset[str] | None = None,
        valid_providers: frozenset[str] | None = None,
        grants: Any = None,
        rate_limiter: RateLimiter | None = None,
    ) -> SqliteControlStore:
        ctl = cls(
            root,
            valid_operations=valid_operations,
            valid_providers=valid_providers,
            grants=grants,
            rate_limiter=rate_limiter,
        )
        ctl.root.mkdir(parents=True, exist_ok=True)
        for path in (ctl.live, ctl.witness, ctl.anchor):
            path.touch(mode=0o600, exist_ok=False)
        with closing(_connect_rw(ctl.live)) as db:
            db.executescript(
                """
                CREATE TABLE sequence (id INTEGER PRIMARY KEY, revision INTEGER NOT NULL);
                INSERT INTO sequence VALUES(1, 0);
                CREATE TABLE gates (
                    name TEXT PRIMARY KEY,
                    active INTEGER NOT NULL,
                    generation INTEGER NOT NULL
                );
                CREATE TABLE sessions (
                    session_id TEXT PRIMARY KEY,
                    principal TEXT NOT NULL,
                    peer_uid INTEGER NOT NULL,
                    binding TEXT NOT NULL,
                    active INTEGER NOT NULL,
                    created_ns INTEGER NOT NULL
                );
                CREATE TABLE pending_ops (
                    ref TEXT PRIMARY KEY,
                    session_id TEXT NOT NULL,
                    principal TEXT NOT NULL,
                    provider TEXT NOT NULL,
                    operation TEXT NOT NULL,
                    binding TEXT NOT NULL,
                    state TEXT NOT NULL,
                    created_ns INTEGER NOT NULL
                );
                CREATE TABLE receipts (
                    id INTEGER PRIMARY KEY,
                    time_ns INTEGER NOT NULL,
                    ref TEXT NOT NULL,
                    principal TEXT NOT NULL,
                    peer_uid INTEGER,
                    session_id TEXT,
                    method TEXT NOT NULL,
                    provider TEXT,
                    operation TEXT,
                    outcome TEXT NOT NULL,
                    reason TEXT
                );
                """
            )
            initial = [("control", 1, 1)] + [
                (f"principal:{p}", 1, 1) for p in sorted(set(principals))
            ]
            db.executemany("INSERT INTO gates VALUES(?,?,?)", initial)
        with closing(_connect_rw(ctl.witness)) as db:
            db.execute("CREATE TABLE journal (revision INTEGER PRIMARY KEY)")
            db.execute("INSERT INTO journal VALUES(0)")
        with closing(_connect_rw(ctl.anchor)) as db:
            db.execute("CREATE TABLE high_water (revision INTEGER NOT NULL)")
            db.execute("INSERT INTO high_water VALUES(0)")
        return ctl

    @classmethod
    def open_or_create(
        cls,
        root: str | Path,
        principals: Sequence[str],
        *,
        valid_operations: frozenset[str] | None = None,
        valid_providers: frozenset[str] | None = None,
        grants: Any = None,
        rate_limiter: RateLimiter | None = None,
    ) -> SqliteControlStore:
        root_path = Path(root).resolve()
        files = [
            root_path / "control.sqlite",
            root_path / "witness.sqlite",
            root_path / "high-water.sqlite",
        ]
        existing = [p.exists() for p in files]
        if not any(existing):
            return cls.create(
                root_path,
                principals,
                valid_operations=valid_operations,
                valid_providers=valid_providers,
                grants=grants,
                rate_limiter=rate_limiter,
            )
        if not all(existing):
            # Partial files must fail closed rather than silently recreating a missing journal.
            raise Unavailable("Unavailable")
        ctl = cls(
            root_path,
            valid_operations=valid_operations,
            valid_providers=valid_providers,
            grants=grants,
            rate_limiter=rate_limiter,
        )
        ctl.ensure_principals(principals)
        return ctl

    @contextmanager
    def transaction(self, *, admin: bool = False) -> Iterator[sqlite3.Connection]:
        """Serialize updates across live DB, witness journal and high-water anchor."""
        try:
            with (
                closing(_connect_rw(self.live)) as db,
                closing(_connect_rw(self.witness)) as journal,
                closing(_connect_rw(self.anchor)) as anchor,
            ):
                db.execute("BEGIN IMMEDIATE")
                journal.execute("BEGIN IMMEDIATE")
                anchor.execute("BEGIN IMMEDIATE")
                live = db.execute("SELECT revision FROM sequence WHERE id=1").fetchone()
                last = journal.execute("SELECT max(revision) FROM journal").fetchone()
                high = anchor.execute("SELECT revision FROM high_water").fetchone()
                if not live or not last or not high or live[0] != last[0] or last[0] != high[0]:
                    raise Unavailable("Unavailable")
                if not admin and not self._gate_gen(db, "control"):
                    raise Denied()
                yield db
                if not db.total_changes:
                    db.rollback()
                    journal.rollback()
                    anchor.rollback()
                    return
                revision = live[0] + 1
                anchor.execute("UPDATE high_water SET revision=?", (revision,))
                anchor.commit()
                db.execute("UPDATE sequence SET revision=? WHERE id=1", (revision,))
                db.commit()
                journal.execute("INSERT INTO journal VALUES(?)", (revision,))
                journal.commit()
        except sqlite3.Error as exc:
            raise Unavailable("Unavailable") from exc

    @staticmethod
    def _gate_gen(db: sqlite3.Connection, name: str) -> int | None:
        row = db.execute(
            "SELECT generation FROM gates WHERE name=? AND active=1", (name,)
        ).fetchone()
        return int(row[0]) if row else None

    def ensure_principals(self, principals: Sequence[str]) -> None:
        with self.transaction(admin=True) as db:
            for principal in sorted(set(principals)):
                db.execute(
                    "INSERT OR IGNORE INTO gates(name, active, generation) VALUES(?, 1, 1)",
                    (f"principal:{principal}",),
                )

    def _current_gens(self, db: sqlite3.Connection, principal: str) -> tuple[int, int, str]:
        ctrl_gen = self._gate_gen(db, "control")
        prin_gen = self._gate_gen(db, f"principal:{principal}")
        if not ctrl_gen or not prin_gen:
            raise Denied()
        binding = _digest(("control", ctrl_gen), (f"principal:{principal}", prin_gen))
        return ctrl_gen, prin_gen, binding

    def _current_binding(self, db: sqlite3.Connection, principal: str) -> str:
        _, _, binding = self._current_gens(db, principal)
        return binding

    def _insert_receipt(
        self,
        db: sqlite3.Connection,
        *,
        principal: str,
        peer_uid: int | None,
        session_id: str | None,
        method: str,
        provider: str | None,
        operation: str | None,
        outcome: str,
        reason: str | None = None,
        ref: str | None = None,
    ) -> str:
        safe_principal = principal
        if safe_principal not in ("admin", "unmapped"):
            exists = db.execute(
                "SELECT 1 FROM gates WHERE name=?", (f"principal:{safe_principal}",)
            ).fetchone()
            if not exists:
                safe_principal = "unmapped"
        row = sanitize_receipt(
            principal=safe_principal,
            method=method,
            outcome=outcome,
            known_principals=None,
            valid_providers=self._valid_providers,
            valid_operations=self._valid_operations,
            provider=provider,
            operation=operation,
            reason=reason,
            ref=ref,
            peer_uid=peer_uid,
            session_id=session_id,
        )
        db.execute(
            """
            INSERT INTO receipts(
                time_ns, ref, principal, peer_uid, session_id,
                method, provider, operation, outcome, reason
            ) VALUES(?,?,?,?,?,?,?,?,?,?)
            """,
            (
                row["time_ns"],
                row["ref"],
                row["principal"],
                row["peer_uid"],
                row["session_id"],
                row["method"],
                row["provider"],
                row["operation"],
                row["outcome"],
                row["reason"],
            ),
        )
        return str(row["ref"])

    def record_receipt(
        self,
        *,
        principal: str,
        peer_uid: int | None,
        session_id: str | None,
        method: str,
        provider: str | None,
        operation: str | None,
        outcome: str,
        reason: str | None = None,
        ref: str | None = None,
    ) -> str:
        """Record a masked receipt even while a global stop is active (uses admin tx)."""
        with self.transaction(admin=True) as db:
            return self._insert_receipt(
                db,
                principal=principal,
                peer_uid=peer_uid,
                session_id=session_id,
                method=method,
                provider=provider,
                operation=operation,
                outcome=outcome,
                reason=reason,
                ref=ref,
            )

    def open_session(self, principal: str, peer_uid: int) -> str:
        session_id = uuid4().hex
        with self.transaction() as db:
            binding = self._current_binding(db, principal)
            db.execute(
                "INSERT INTO sessions VALUES(?,?,?,?,1,?)",
                (session_id, principal, peer_uid, binding, time.time_ns()),
            )
            self._insert_receipt(
                db,
                principal=principal,
                peer_uid=peer_uid,
                session_id=session_id,
                method="connect",
                provider=None,
                operation=None,
                outcome="session_started",
                reason=None,
            )
        return session_id

    def _verify_session_gens(
        self, db: sqlite3.Connection, session_id: str | None, principal: str
    ) -> tuple[int, int, str]:
        if not session_id:
            raise Denied()
        ctrl_gen, prin_gen, binding = self._current_gens(db, principal)
        row = db.execute(
            "SELECT principal, binding, active FROM sessions WHERE session_id=?",
            (session_id,),
        ).fetchone()
        if (
            not row
            or row["principal"] != principal
            or row["active"] != 1
            or row["binding"] != binding
        ):
            raise Denied()
        return ctrl_gen, prin_gen, binding

    def _verify_session(
        self, db: sqlite3.Connection, session_id: str | None, principal: str
    ) -> str:
        _, _, binding = self._verify_session_gens(db, session_id, principal)
        return binding

    def check_session(self, session_id: str | None, principal: str) -> None:
        with self.transaction() as db:
            self._verify_session(db, session_id, principal)

    def admit_call(
        self,
        session_id: str | None,
        principal: str,
        provider: str,
        operation: str,
    ) -> str:
        ref = uuid4().hex
        with self.transaction() as db:
            binding = self._verify_session(db, session_id, principal)
            db.execute(
                "INSERT INTO pending_ops VALUES(?,?,?,?,?,?,?,?)",
                (
                    ref,
                    session_id,
                    principal,
                    provider,
                    operation,
                    binding,
                    "pending",
                    time.time_ns(),
                ),
            )
        return ref

    def release_call(
        self,
        ref: str,
        session_id: str | None,
        principal: str,
        peer_uid: int | None,
        provider: str | None,
        operation: str | None,
        *,
        expected_digest: str | None = None,
        expected_grant_version: int | None = None,
    ) -> None:
        """Recheck authority and pending state before releasing a broker result.

        If release is denied, records the hold and masked denied receipt in a
        separate committed admin transaction outside the rolled-back check so no
        row stays `pending` and the call's ref always has a committed receipt.
        """
        deny_reason: str | None = None
        eff_provider = provider
        eff_operation = operation
        eff_uid = peer_uid
        try:
            with self.transaction(admin=True) as db:
                row = db.execute("SELECT * FROM pending_ops WHERE ref=?", (ref,)).fetchone()
                if row is not None:
                    if eff_provider is None:
                        eff_provider = row["provider"]
                    if eff_operation is None:
                        eff_operation = row["operation"]
                if eff_uid is None and session_id:
                    srow = db.execute(
                        "SELECT peer_uid FROM sessions WHERE session_id=?", (session_id,)
                    ).fetchone()
                    if srow is not None:
                        eff_uid = int(srow["peer_uid"])

                try:
                    binding = self._verify_session(db, session_id, principal)
                except Denied:
                    deny_reason = "stopped"
                    raise

                if expected_digest is not None and binding != expected_digest:
                    deny_reason = "stopped"
                    raise Denied()

                if (
                    not row
                    or row["session_id"] != session_id
                    or row["principal"] != principal
                    or (provider is not None and row["provider"] != provider)
                    or (operation is not None and row["operation"] != operation)
                    or row["binding"] != binding
                    or row["state"] != "pending"
                ):
                    deny_reason = "session_revoked"
                    raise Denied()

                if self._grants is not None and eff_provider is not None:
                    grant_info = self.grant(principal, eff_provider)
                    if grant_info is None or (
                        expected_grant_version is not None
                        and grant_info[1] != expected_grant_version
                    ):
                        deny_reason = "grant_revoked"
                        raise Denied()

                db.execute("UPDATE pending_ops SET state='released' WHERE ref=?", (ref,))
                self._insert_receipt(
                    db,
                    principal=principal,
                    peer_uid=eff_uid,
                    session_id=session_id,
                    method="tools/call",
                    provider=eff_provider,
                    operation=eff_operation,
                    outcome="allowed",
                    reason=None,
                    ref=ref,
                )
        except Denied:
            with self.transaction(admin=True) as db:
                db.execute(
                    "UPDATE pending_ops SET state='held' WHERE ref=? AND state='pending'",
                    (ref,),
                )
                self._insert_receipt(
                    db,
                    principal=principal,
                    peer_uid=eff_uid,
                    session_id=session_id,
                    method="tools/call",
                    provider=eff_provider,
                    operation=eff_operation,
                    outcome="denied",
                    reason=deny_reason or "session_revoked",
                    ref=ref,
                )
            raise

    def abort_call(
        self,
        ref: str,
        session_id: str | None,
        principal: str,
        peer_uid: int | None,
        provider: str | None,
        operation: str | None,
        *,
        outcome: str,
        reason: str,
    ) -> None:
        with self.transaction(admin=True) as db:
            db.execute(
                "UPDATE pending_ops SET state='aborted' WHERE ref=? AND state='pending'",
                (ref,),
            )
            self._insert_receipt(
                db,
                principal=principal,
                peer_uid=peer_uid,
                session_id=session_id,
                method="tools/call",
                provider=provider,
                operation=operation,
                outcome=outcome,
                reason=reason,
                ref=ref,
            )

    # --- ControlStore protocol methods ---

    def resolve(self, identity: Any) -> tuple[str, str] | None:
        if self._grants is None:
            raise Unavailable("Unavailable")
        if isinstance(identity, SocketIdentity):
            peer_uid: Any = identity.peer_uid
            session_id = identity.session_id
        elif type(identity) is int:
            peer_uid = identity
            session_id = None
        elif hasattr(identity, "peer_uid"):
            peer_uid = identity.peer_uid
            session_id = getattr(identity, "session_id", None)
        else:
            return None
        principal = self._grants.principal_for_uid(peer_uid)
        if principal is None:
            return None
        return principal, session_id or ""

    def gates(self, principal: str, binding: str) -> GateSnapshot:
        with self.transaction() as db:
            ctrl_gen, prin_gen, _ = self._verify_session_gens(db, binding or None, principal)
        return GateSnapshot(
            principal=principal,
            binding=binding,
            control=ctrl_gen,
            principal_gen=prin_gen,
        )

    def grant(self, principal: str, provider: str) -> tuple[Grant, int] | None:
        if self._grants is None:
            raise Unavailable("Unavailable")
        grant = self._grants.grant_for(principal, provider)
        if grant is None:
            return None
        return grant, 1

    def admit(self, gen: GateSnapshot, op: AdmittedOp) -> str:
        ref = uuid4().hex
        with self.transaction() as db:
            binding = self._verify_session(db, gen.binding or None, gen.principal)
            if binding != gen.digest():
                raise Denied()
            db.execute(
                "INSERT INTO pending_ops VALUES(?,?,?,?,?,?,?,?)",
                (
                    ref,
                    gen.binding,
                    gen.principal,
                    op.provider,
                    op.operation,
                    binding,
                    "pending",
                    time.time_ns(),
                ),
            )
        return ref

    def release(self, ref: str, gen: GateSnapshot) -> None:
        ctx_uid, ctx_session = self._current_ctx()
        session_id = gen.binding or ctx_session
        self.release_call(
            ref,
            session_id,
            gen.principal,
            ctx_uid,
            gen.provider,
            gen.operation,
            expected_digest=gen.digest(),
            expected_grant_version=gen.grant_version,
        )

    def abort(self, ref: str, outcome: str, reason: str) -> None:
        ctx_uid, ctx_session = self._current_ctx()
        with self.transaction(admin=True) as db:
            row = db.execute("SELECT * FROM pending_ops WHERE ref=?", (ref,)).fetchone()
            db.execute(
                "UPDATE pending_ops SET state='aborted' WHERE ref=? AND state='pending'",
                (ref,),
            )
            principal = row["principal"] if row else "unmapped"
            session_id = (row["session_id"] if row else None) or ctx_session
            provider = row["provider"] if row else None
            operation = row["operation"] if row else None
            peer_uid = ctx_uid
            if peer_uid is None and session_id:
                srow = db.execute(
                    "SELECT peer_uid FROM sessions WHERE session_id=?", (session_id,)
                ).fetchone()
                if srow is not None:
                    peer_uid = int(srow["peer_uid"])
            self._insert_receipt(
                db,
                principal=principal,
                peer_uid=peer_uid,
                session_id=session_id,
                method="tools/call",
                provider=provider,
                operation=operation,
                outcome=outcome,
                reason=reason,
                ref=ref,
            )

    def receipt(self, **masked: Any) -> str:
        ctx_uid, ctx_session = self._current_ctx()
        peer_uid = masked.get("peer_uid", ctx_uid)
        session_id = masked.get("session_id")
        if session_id is None:
            session_id = masked.get("binding") or ctx_session
        return self.record_receipt(
            principal=masked.get("principal", "unmapped"),
            peer_uid=peer_uid,
            session_id=session_id,
            method=masked.get("method", "other"),
            provider=masked.get("provider"),
            operation=masked.get("operation"),
            outcome=masked.get("outcome", "denied"),
            reason=masked.get("reason"),
            ref=masked.get("ref"),
        )

    def allow_rate(self, principal: str) -> bool:
        if self._rate_limiter is None:
            return True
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

    def stop(self, target: str) -> None:
        """Stop one principal or all principals ('all'). Invalidates active sessions and holds pending work."""
        with self.transaction(admin=True) as db:
            if target in ("all", "control"):
                gate_name = "control"
                reason = "control_stop"
                is_all = True
                principal_name = ""
            else:
                principal_name = target.removeprefix("principal:")
                gate_name = f"principal:{principal_name}"
                reason = "principal_stop"
                is_all = False
            cur = db.execute(
                "UPDATE gates SET active=0, generation=generation+1 WHERE name=?",
                (gate_name,),
            )
            if cur.rowcount != 1:
                raise Denied()
            if is_all:
                db.execute("UPDATE sessions SET active=0 WHERE active=1")
                db.execute("UPDATE pending_ops SET state='held' WHERE state='pending'")
            else:
                db.execute(
                    "UPDATE sessions SET active=0 WHERE principal=? AND active=1",
                    (principal_name,),
                )
                db.execute(
                    "UPDATE pending_ops SET state='held' WHERE principal=? AND state='pending'",
                    (principal_name,),
                )
            self._insert_receipt(
                db,
                principal="admin",
                peer_uid=None,
                session_id=None,
                method="admin",
                provider=None,
                operation=None,
                outcome="hold",
                reason=reason,
            )

    def lift(self, target: str) -> None:
        """Lift a stop for one principal or 'all'. Never revives old sessions or held operations (P-24)."""
        with self.transaction(admin=True) as db:
            if target in ("all", "control"):
                gate_name = "control"
                reason = "control_lift"
            else:
                principal_name = target.removeprefix("principal:")
                gate_name = f"principal:{principal_name}"
                reason = "principal_lift"
            cur = db.execute(
                "UPDATE gates SET active=1, generation=generation+1 WHERE name=?",
                (gate_name,),
            )
            if cur.rowcount != 1:
                raise Denied()
            self._insert_receipt(
                db,
                principal="admin",
                peer_uid=None,
                session_id=None,
                method="admin",
                provider=None,
                operation=None,
                outcome="lift",
                reason=reason,
            )

    def status_snapshot(self) -> dict[str, Any]:
        with self.transaction(admin=True) as db:
            gates = {
                row["name"]: {"active": bool(row["active"]), "generation": int(row["generation"])}
                for row in db.execute("SELECT name, active, generation FROM gates ORDER BY name")
            }
            active_sessions = {
                row["principal"]: int(row["cnt"])
                for row in db.execute(
                    "SELECT principal, count(*) AS cnt FROM sessions WHERE active=1 GROUP BY principal"
                )
            }
            held_ops = int(
                db.execute("SELECT count(*) FROM pending_ops WHERE state='held'").fetchone()[0]
            )
            pending_ops = int(
                db.execute("SELECT count(*) FROM pending_ops WHERE state='pending'").fetchone()[0]
            )
            receipt_count = int(db.execute("SELECT count(*) FROM receipts").fetchone()[0])
            revision = int(db.execute("SELECT revision FROM sequence WHERE id=1").fetchone()[0])
        principals = {}
        for name, info in gates.items():
            if name.startswith("principal:"):
                pname = name.split(":", 1)[1]
                principals[pname] = {
                    **info,
                    "active_sessions": active_sessions.get(pname, 0),
                }
        return {
            "revision": revision,
            "control": gates.get("control", {"active": False, "generation": 0}),
            "principals": principals,
            "pending_ops": pending_ops,
            "held_ops": held_ops,
            "receipt_count": receipt_count,
        }

    def receipts(self, *, last: int | None = None) -> list[dict[str, Any]]:
        with self.transaction(admin=True) as db:
            if last is not None:
                if type(last) is not int or last < 1:
                    raise Invalid()
                rows = db.execute(
                    "SELECT * FROM receipts ORDER BY id DESC LIMIT ?", (last,)
                ).fetchall()
                rows = list(reversed(rows))
            else:
                rows = db.execute("SELECT * FROM receipts ORDER BY id ASC").fetchall()
        return [dict(row) for row in rows]

    def pending_states(self) -> list[dict[str, Any]]:
        with self.transaction(admin=True) as db:
            rows = db.execute("SELECT * FROM pending_ops ORDER BY created_ns ASC").fetchall()
        return [dict(row) for row in rows]
