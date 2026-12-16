"""Glue between `core.mcp.Gateway` and Licit's ports. No change to `core/`.

Inferred · Licit lead (Claude Fable 5.2), 16 Dec 2026. Revised the same day
after the independent design review (F-05, F-10).

`core.mcp.Gateway` calls its broker as `(principal, operation, arguments,
grant)`. A `BrokerLink` needs the admission ref too. `AdmissionRecorder` wraps
any `ControlStore` and remembers what the current thread was just admitted for,
the way `DynamoControlStore.peek_last_admitted` does on AWS.

Off AWS an engine can't look the admission up in a shared database (L-3), so
this file is where an admission is tied to exactly one call: same person, same
connection, same operation, same arguments, used once, and dropped the moment
the gateway aborts or releases it.
"""

from __future__ import annotations

import threading
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

from connectors.base import Denied, Grant, Invalid, Unavailable
from core.control import AdmittedOp, GateSnapshot, args_digest
from core.mcp import SAFE_UNAVAILABLE_MESSAGES, BrokerCallable

from .ports import AdmittedFrame, BrokerLink, BrokerReply


class LinkUnavailable(Unavailable):
    """An `Unavailable` that carries the receipt reason `core.mcp` looks for."""

    def __init__(self, message: str, *, receipt_reason: str) -> None:
        super().__init__(message)
        self.receipt_reason = receipt_reason


@dataclass(frozen=True)
class Admission:
    """What one admission was for. Compared field by field before a frame is made."""

    ref: str
    principal: str
    provider: str
    operation: str
    grant_version: int
    args_digest: str | None


class AdmissionRecorder:
    """A `ControlStore` wrapper that records each thread's live admission.

    `admit` arms it. `abort`, `release` and `take_admission` disarm it, so an
    admission the gateway gave up on can never be turned into a frame later.
    Every other attribute passes straight through to the wrapped store.
    """

    def __init__(self, store: Any) -> None:
        self._store = store
        self._local = threading.local()

    def __getattr__(self, name: str) -> Any:
        return getattr(self._store, name)

    def admit(self, gen: GateSnapshot, op: AdmittedOp) -> str:
        self._local.last = None
        ref = self._store.admit(gen, op)
        self._local.last = Admission(
            ref=ref,
            principal=gen.principal,
            provider=op.provider,
            operation=op.operation,
            grant_version=op.grant_version,
            args_digest=op.args_digest,
        )
        return ref

    def abort(self, ref: str, outcome: str, reason: str) -> None:
        self._local.last = None
        return self._store.abort(ref, outcome, reason)

    def release(self, ref: str, gen: GateSnapshot) -> None:
        self._local.last = None
        return self._store.release(ref, gen)

    def take_admission(self) -> Admission | None:
        """Return and clear this thread's live admission. One use each."""
        last = getattr(self._local, "last", None)
        self._local.last = None
        return last


def broker_callable(link: BrokerLink, control: AdmissionRecorder) -> BrokerCallable:
    """Adapt a `BrokerLink` to the callable `core.mcp.Gateway` expects.

    Fails closed. No live admission, or one that was made for a different
    person, connection, operation or arguments, means `Denied`. A reply that is
    not a well-formed `BrokerReply` means `Unavailable` with reason `broker_fault`.
    """
    if not isinstance(control, AdmissionRecorder):
        raise TypeError("control must be an AdmissionRecorder")

    def call(principal: str, operation: str, arguments: dict[str, Any], grant: Grant) -> dict[str, Any]:
        admitted = control.take_admission()
        if (
            admitted is None
            or grant.principal != principal
            or admitted.principal != principal
            or admitted.provider != grant.provider
            or admitted.operation != operation
            or admitted.args_digest is None
            or admitted.args_digest != args_digest(arguments)
        ):
            raise Denied()
        try:
            frame = AdmittedFrame(
                op_ref=admitted.ref,
                principal=principal,
                operation=operation,
                arguments=arguments,
                grant=grant,
                grant_version=admitted.grant_version,
            )
        except (ValueError, TypeError):
            raise Denied() from None
        try:
            reply = link.call(frame)
        except Exception:  # noqa: BLE001 - a link must not raise; treat it as a fault
            raise LinkUnavailable("Unavailable", receipt_reason="broker_fault") from None
        if not isinstance(reply, BrokerReply):
            raise LinkUnavailable("Unavailable", receipt_reason="broker_fault")
        if reply.ok:
            assert reply.result is not None
            return reply.result
        if reply.error == "denied":
            raise Denied()
        if reply.error == "invalid":
            raise Invalid()
        message = reply.message if reply.message in SAFE_UNAVAILABLE_MESSAGES else "Unavailable"
        if reply.reason is not None:
            raise LinkUnavailable(message, receipt_reason=reply.reason)
        raise Unavailable(message)

    return call


class RoutingBrokerLink:
    """Send each frame to the link that owns its connection.

    `routes` is either a mapping from connection name (the grant's provider) to
    a link, or a callable that looks one up at call time. A callable lets a
    connection added while the front runs work without a restart. A frame for a
    connection with no link is denied; it is never sent to a default.

    The owner of the routing table must make sure one connection name belongs
    to one engine only (`LicitStore.put_connections` refuses a second claim).
    """

    def __init__(self, routes: Mapping[str, BrokerLink] | Callable[[str], BrokerLink | None]) -> None:
        if callable(routes):
            self._resolve: Callable[[str], BrokerLink | None] = routes
        elif isinstance(routes, Mapping):
            table = dict(routes)
            self._resolve = table.get
        else:
            raise TypeError("routes must be a mapping or a callable")

    def call(self, frame: AdmittedFrame) -> BrokerReply:
        try:
            link = self._resolve(frame.grant.provider)
        except Exception:  # noqa: BLE001 - a failing lookup must not pick a link
            return BrokerReply.unavailable(reason="broker_fault")
        if link is None:
            return BrokerReply.denied()
        try:
            reply = link.call(frame)
        except Exception:  # noqa: BLE001 - a link must not raise
            return BrokerReply.unavailable(reason="broker_fault")
        if not isinstance(reply, BrokerReply):
            return BrokerReply.unavailable(reason="broker_fault")
        return reply
