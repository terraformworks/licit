"""Licit ports: the small interfaces every host supplies (`spec/licit.md` section 4).

Inferred · Licit lead (Claude Fable 5.2), 16 Dec 2026. Everything host-specific
lives behind these. `ControlStore` already exists in `core/control.py`.

Standard library only. No I/O here.

The three safety properties these types exist to keep:
1. The front can't read a key: only broker-side code ever holds a `Safe`.
2. The broker accepts only front-signed requests and has no public route:
   a `BrokerLink` is the one way from the front to an `Engine`.
3. A tool you aren't granted doesn't exist for you: the front's gateway and
   catalog decide that before any frame is made.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Protocol, runtime_checkable

from connectors.base import Grant
from core.mcp import SAFE_UNAVAILABLE_MESSAGES

# A slot holds one key. Names are fixed-shape so they can't walk a file tree.
SLOT_NAME_RE = re.compile(r"^[a-z][a-z0-9-]{0,62}$")
# A connection name is also the provider id in grants and the first word of its
# commands (`licit <name> ...`). No underscore: command names split on it.
CONNECTION_NAME_RE = re.compile(r"^[a-z][a-z0-9]{0,31}$")
PERSON_RE = re.compile(r"^[a-z][a-z0-9-]{0,62}$")
OP_REF_RE = re.compile(r"^[0-9a-f]{32}$")

CANARY_PREFIX = "LICIT-CANARY-"
CANARY_SLOT = "licit-canary"
MAX_FRAME_AGE_S = 30

REPLY_ERRORS = frozenset({"denied", "invalid", "unavailable"})
REPLY_REASONS = frozenset({"broker_fault", "reply_too_large"})


def valid_slot(name: Any) -> bool:
    return isinstance(name, str) and SLOT_NAME_RE.fullmatch(name) is not None


# A connection's name is the first word of its commands, so it must never be
# one of the door's own words. Otherwise a connection could take over `help`
# or `tools`, or make `tfw` mean something.
RESERVED_CONNECTION_NAMES = frozenset(
    {"licit", "tfw", "tools", "search", "whoami", "call", "help", "connect"}
)


def valid_connection_name(name: Any) -> bool:
    return (
        isinstance(name, str)
        and CONNECTION_NAME_RE.fullmatch(name) is not None
        and name not in RESERVED_CONNECTION_NAMES
    )


def valid_person(name: Any) -> bool:
    return isinstance(name, str) and PERSON_RE.fullmatch(name) is not None


# ------------------------------------------------- private connection names

# Connection names are one set per Licit, because a name is also the first
# word of its commands. If two people could ask for the same private name, the
# second would be refused, and the refusal would tell them that someone has a
# private tool of that name. So a private connection never uses the name the
# person asked for. It uses that name plus a tag that belongs to its owner.
PRIVATE_BASE_MAX = 23
_PRIVATE_ID_RE = re.compile(r"^[a-z][a-z0-9]{0,%d}x[0-9a-f]{8}$" % (PRIVATE_BASE_MAX - 1))


def owner_tag(owner: str) -> str:
    """Eight hex characters that stand for one person in private connection names."""
    if not valid_person(owner):
        raise ValueError("bad owner")
    return hashlib.sha256(b"licit-private-v1\n" + owner.encode("ascii")).hexdigest()[:8]


def private_connection_id(name: str, owner: str) -> str:
    """The connection name for `owner`'s private connection that they call `name`.

    `linear` for one person becomes, say, `linearx3fa9c1d2`. Two people who both
    ask for a private `linear` get two different names, so neither request can
    be refused because of the other, and neither learns the other exists.
    """
    if not valid_connection_name(name) or len(name) > PRIVATE_BASE_MAX:
        raise ValueError("bad private connection name")
    return f"{name}x{owner_tag(owner)}"


def is_private_id(name: Any) -> bool:
    """True when `name` has the shape of a private connection name."""
    return isinstance(name, str) and _PRIVATE_ID_RE.fullmatch(name) is not None


def valid_shared_name(name: Any) -> bool:
    """A shared connection's name must not look like anyone's private one."""
    return valid_connection_name(name) and not is_private_id(name)


def belongs_to(name: Any, owner: str) -> bool:
    """True when `name` is a private connection name made for `owner`."""
    return is_private_id(name) and name.endswith("x" + owner_tag(owner))


# --------------------------------------------------------------------- Safe


@dataclass(frozen=True)
class SlotState:
    """What may be said about a slot. Never the value, its length or a digest."""

    slot: str
    is_set: bool
    owner: str | None = None  # the person, for a private connection; None when shared
    updated_at: int | None = None  # unix seconds


@runtime_checkable
class Safe(Protocol):
    """Broker side only. The front and agents never hold one.

    `read` raises `connectors.base.Denied` for a bad slot name and
    `connectors.base.Unavailable` when the slot is empty, the store fails, or
    the slot does not belong to `owner`.

    `owner` is who the caller believes the slot belongs to: the person for a
    private connection, None for a shared one. A safe must check it by itself
    (the file safe binds it into the seal), so a private slot can never be
    opened as a shared one, whatever a connection record says.
    """

    def read(self, slot: str, *, owner: str | None = None) -> str: ...

    def describe(self, slot: str) -> SlotState: ...


@runtime_checkable
class SafeWriter(Protocol):
    """How a key gets in: the person's paste page or the host's own console.

    Nothing reachable by the front or by an agent may hold one (A-12).
    """

    def put(self, slot: str, value: str, *, owner: str | None = None) -> None: ...

    def delete(self, slot: str) -> None: ...


# ---------------------------------------------------------------- BrokerLink


@dataclass(frozen=True)
class AdmittedFrame:
    """One operation the front has admitted, as it is handed to an engine.

    The front builds it only after `ControlStore.admit` returned `op_ref`.
    Transport details (signature, expiry, audience) belong to the link.
    """

    op_ref: str
    principal: str
    operation: str
    arguments: dict[str, Any]
    grant: Grant
    grant_version: int

    def __post_init__(self) -> None:
        if not isinstance(self.op_ref, str) or OP_REF_RE.fullmatch(self.op_ref) is None:
            raise ValueError("op_ref must be 32 lowercase hex characters")
        if not isinstance(self.principal, str) or not self.principal:
            raise ValueError("principal must be a non-empty string")
        if not isinstance(self.operation, str) or not self.operation:
            raise ValueError("operation must be a non-empty string")
        if not isinstance(self.arguments, dict):
            raise ValueError("arguments must be a dict")
        if not isinstance(self.grant, Grant):
            raise ValueError("grant must be a Grant")
        if self.grant.principal != self.principal:
            raise ValueError("grant principal must equal the frame principal")
        if not self.grant.provider.strip() or not self.grant.workspace.strip() or not self.grant.resources:
            raise ValueError("grant must name a provider, a workspace and at least one resource")
        if not all(r.strip() for r in self.grant.resources):
            raise ValueError("grant resources must not be blank")
        if type(self.grant_version) is not int or self.grant_version < 1:
            raise ValueError("grant_version must be an integer >= 1")


@dataclass(frozen=True)
class BrokerReply:
    """What an engine says back. Never an exception text or a key."""

    ok: bool
    result: dict[str, Any] | None = None
    error: str | None = None  # one of REPLY_ERRORS when not ok
    message: str | None = None  # only a core SAFE_UNAVAILABLE_MESSAGES value
    reason: str | None = None  # one of REPLY_REASONS, for receipts

    def __post_init__(self) -> None:
        if self.ok:
            if not isinstance(self.result, dict) or self.error is not None:
                raise ValueError("an ok reply carries a result dict and no error")
        else:
            if self.error not in REPLY_ERRORS or self.result is not None:
                raise ValueError("a failed reply carries one known error and no result")
        if self.reason is not None and self.reason not in REPLY_REASONS:
            raise ValueError("unknown reply reason")
        if self.message is not None and (self.ok or self.message not in SAFE_UNAVAILABLE_MESSAGES):
            raise ValueError("a reply message must be one of the fixed safe messages")

    @classmethod
    def denied(cls) -> BrokerReply:
        return cls(ok=False, error="denied")

    @classmethod
    def invalid(cls) -> BrokerReply:
        return cls(ok=False, error="invalid")

    @classmethod
    def unavailable(cls, message: str = "Unavailable", reason: str | None = None) -> BrokerReply:
        return cls(ok=False, error="unavailable", message=message, reason=reason)


@runtime_checkable
class Engine(Protocol):
    """Broker side. Runs one admitted frame with keys from its own `Safe`.

    Must never raise: every failure is a `BrokerReply`.
    """

    def handle(self, frame: AdmittedFrame) -> BrokerReply: ...


@runtime_checkable
class ControlEngine(Protocol):
    """Broker side. An engine that also takes signed control actions from the front.

    `action` is one of `wire.CONTROL_ACTIONS`. `person` is who the front says is
    asking, or None for the front itself. Must never raise and never return a key.
    """

    def control(self, action: str, person: str | None, params: dict[str, Any]) -> BrokerReply: ...


@runtime_checkable
class BrokerLink(Protocol):
    """Front side. The only way from the front to an engine.

    Must never raise: a link fault is `BrokerReply.unavailable(reason="broker_fault")`.
    """

    def call(self, frame: AdmittedFrame) -> BrokerReply: ...


# ------------------------------------------------------------ CallerVerifier


@dataclass(frozen=True)
class Request:
    """One HTTP request as the front saw it. Header names are lower-case.

    A header sent more than once keeps every value, as a sequence, so a
    verifier can refuse it instead of silently picking one.
    """

    method: str
    path: str
    headers: Mapping[str, str | Sequence[str]] = field(default_factory=dict)
    body: bytes = b""


@dataclass(frozen=True)
class Caller:
    """A transport-verified caller. `ControlStore.resolve(caller)` maps it to
    `(person, caller name)`. Nothing in a request body can set or change it."""

    kind: str  # "device", "oauth" or "workload"
    key: str  # stable id, for example a device key id

    def __post_init__(self) -> None:
        if self.kind not in ("device", "oauth", "workload"):
            raise ValueError("unknown caller kind")
        if not isinstance(self.key, str) or not self.key:
            raise ValueError("caller key must be a non-empty string")


@runtime_checkable
class CallerVerifier(Protocol):
    """Front side. Returns None for anything it can't prove; never raises."""

    def verify(self, request: Request) -> Caller | None: ...


# ------------------------------------------------------------- Connections


@dataclass(frozen=True)
class Connection:
    """One tool connection on a Licit. Holds no key, only the slot's name.

    `owner is None` means shared: an admin may grant it. A private connection
    names its person. Only that person's callers may be granted or use it, and
    nobody else may list it (A-40; label in `licit/README.md`).
    """

    name: str  # provider id in grants; first word of its commands
    connector: str  # "github", "linear", ... or "relay"
    slot: str
    owner: str | None = None
    # A ceiling the engine enforces on every frame, whatever the front signed.
    # None means no ceiling. Set by whoever runs the host, on the engine's side.
    workspace: str | None = None
    allowed_resources: frozenset[str] | None = None

    def __post_init__(self) -> None:
        if not valid_connection_name(self.name):
            raise ValueError("bad connection name")
        if not isinstance(self.connector, str) or not self.connector:
            raise ValueError("bad connector")
        if not valid_slot(self.slot):
            raise ValueError("bad slot name")
        if self.owner is not None and not valid_person(self.owner):
            raise ValueError("bad owner")
        if self.workspace is not None and (not isinstance(self.workspace, str) or not self.workspace.strip()):
            raise ValueError("a workspace ceiling must be a non-empty string")
        if self.allowed_resources is not None and (
            not isinstance(self.allowed_resources, frozenset)
            or not self.allowed_resources
            or not all(isinstance(r, str) and r.strip() for r in self.allowed_resources)
        ):
            raise ValueError("a resource ceiling must be a non-empty frozenset of strings")

    def usable_by(self, person: str) -> bool:
        """True when `person` may be granted this connection at all."""
        return self.owner is None or self.owner == person

    def within_ceiling(self, grant: Grant) -> bool:
        """True when `grant` stays inside this connection's ceiling.

        An engine checks this on every frame. It limits what a front that has
        been taken over can ask for on a shared key (`spec/licit.md` section 15,
        weak spot 1) until grants are signed by the owner.
        """
        if self.workspace is not None and grant.workspace != self.workspace:
            return False
        if self.allowed_resources is not None and not grant.resources <= self.allowed_resources:
            return False
        return True
