"""Connection lifecycle for Licit's MCP relay (`licit connect <vendor>`).

Inferred · Builder E, 16 Dec 2026 (updated for fix round 1: Listed-only, B1, H2, M4, M9).
- Connects ONLY to listed vendors (`vendors.json` + host local listed vendors).
- Private connections derive per-owner IDs (`ports.private_connection_id(name, person)`)
  and per-owner slots (`relay-<id>`), eliminating cross-user name collisions and
  existence oracles (B1).
- Shared connections require `valid_shared_name` and `admin=True`.
- Reserves the connection ID at `begin_connect`, checks ID/slot exclusivity
  before touching `SafeWriter` in `finish_connect`, never deletes a slot owned by
  a registered connection (H2), and lets `disconnect` remove orphan slots (M9).
"""

from __future__ import annotations

from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path

from connectors.base import Denied
from licit.ports import (
    Connection,
    Safe,
    SafeWriter,
    private_connection_id,
    valid_connection_name,
    valid_person,
    valid_shared_name,
    valid_slot,
)

from .catalog import ChangeNote, ConnectionCatalog, RelayToolRecord
from .engine import RelayConnectionState, RelayEngine
from .oauth import OAuthManager, PendingAuth
from .vendors import Vendor, find


class ConnectError(Exception):
    """Sanitized connection lifecycle failure."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason

    def __repr__(self) -> str:
        return f"{self.__class__.__name__}({self.reason!r})"


class VendorNotFoundError(ConnectError):
    """Target is not a listed vendor name or exact listed vendor URL."""

    def __init__(self) -> None:
        super().__init__("vendor_not_found")


@dataclass(frozen=True)
class ConnectStart:
    """Returned by `begin_connect`; also unpacks as `(authorization_url, state)`."""

    authorization_url: str
    state: str
    name: str
    slot: str
    owner: str | None
    vendor: Vendor

    def __iter__(self) -> Iterator[str]:
        yield self.authorization_url
        yield self.state


def slot_for_connection(name: str) -> str:
    if not valid_connection_name(name):
        raise ValueError("invalid connection name")
    slot = f"relay-{name}"
    if not valid_slot(slot):
        raise ValueError("invalid derived slot name")
    return slot


class RelayConnect:
    """Coordinates listed-vendor lookup, OAuth sign-in, tool pinning and `RelayEngine`."""

    def __init__(
        self,
        *,
        safe: Safe,
        safe_writer: SafeWriter,
        oauth: OAuthManager,
        engine: RelayEngine,
        records_path: Path | str | None = None,
        vendors_path: Path | str | None = None,
        extra_listed_vendors: Sequence[Vendor] = (),
        allow_loopback_http: bool = False,
    ) -> None:
        if not isinstance(safe, Safe):
            raise TypeError("safe must implement ports.Safe")
        if not isinstance(safe_writer, SafeWriter):
            raise TypeError("safe_writer must implement ports.SafeWriter")
        if not isinstance(oauth, OAuthManager):
            raise TypeError("oauth must be an OAuthManager")
        if not isinstance(engine, RelayEngine):
            raise TypeError("engine must be a RelayEngine")

        self._safe = safe
        self._safe_writer = safe_writer
        self._oauth = oauth
        self._engine = engine
        self._vendors_path = vendors_path
        self._extra_listed = tuple(extra_listed_vendors)
        self._allow_loopback_http = bool(allow_loopback_http)
        if records_path is not None:
            self._engine.configure_records_path(records_path)
        self._engine.attach_controller(self)

    def __repr__(self) -> str:
        return f"RelayConnect(engine={self._engine!r})"

    @property
    def engine(self) -> RelayEngine:
        return self._engine

    def begin_connect(
        self,
        person: str,
        vendor_or_url: str,
        *,
        name: str | None = None,
        private: bool = False,
        admin: bool = True,
    ) -> ConnectStart:
        """Resolve a listed vendor, reserve ID, register OAuth client and return consent URL."""
        if not valid_person(person):
            raise ValueError("invalid person")
        if not isinstance(private, bool):
            raise TypeError("private must be a bool")
        if not isinstance(admin, bool):
            raise TypeError("admin must be a bool")

        vendor = find(
            vendor_or_url,
            vendors_path=self._vendors_path,
            extra_listed=self._extra_listed,
            allow_loopback_http=self._allow_loopback_http,
        )
        if vendor is None or not vendor.listed:
            raise VendorNotFoundError()

        base_name = vendor.name if name is None else name
        if private:
            conn_id = private_connection_id(base_name, person)
            owner: str | None = person
        else:
            if not admin:
                raise Denied()
            if not valid_shared_name(base_name):
                raise ValueError("invalid shared connection name")
            conn_id = base_name
            owner = None

        slot = slot_for_connection(conn_id)
        if self._engine.has_connection_or_slot(conn_id, slot):
            raise ConnectError("connection_already_exists")

        auth_url, state = self._oauth.begin(
            person=person,
            connection_name=conn_id,
            slot=slot,
            owner=owner,
            mcp_url=vendor.mcp_url,
            vendor_name=vendor.name,
            vendor_domain=vendor.domain,
            listed=True,
            requested_scopes=vendor.scopes,
        )
        return ConnectStart(
            authorization_url=auth_url,
            state=state,
            name=conn_id,
            slot=slot,
            owner=owner,
            vendor=vendor,
        )

    def finish_connect(
        self,
        state: str,
        code: str,
        iss: str | None = None,
        *,
        person: str | None = None,
        enforce_person: bool = False,
    ) -> RelayConnectionState:
        """Complete OAuth callback, pin tools, and register connection safely (H2)."""

        def _ensure_not_registered(matched: PendingAuth) -> None:
            if self._engine.has_connection_or_slot(matched.connection_name, matched.slot):
                raise ConnectError("connection_already_exists")

        completed, slot_json = self._oauth.exchange_pending(
            state,
            code,
            iss=iss,
            person=person,
            enforce_person=enforce_person,
            before_exchange=_ensure_not_registered,
        )

        # H2: Check again before writing to the safe; never overwrite an active slot.
        if self._engine.has_connection_or_slot(completed.connection_name, completed.slot):
            del slot_json
            raise ConnectError("connection_already_exists")

        self._oauth.store_completed(completed, slot_json)
        del slot_json

        vendor = Vendor(
            name=completed.vendor_name,
            domain=completed.vendor_domain,
            mcp_url=completed.resource,
            listed=True,
            source="list",
            scopes=completed.vendor_scopes,
        )
        client = self._engine.make_client(
            completed.slot,
            vendor.mcp_url,
            owner=completed.owner,
        )
        try:
            _ = client.discover()
            tools = client.list_tools()
            catalog = ConnectionCatalog(
                completed.connection_name,
                tools,
                listed=True,
            )
            conn = Connection(
                name=completed.connection_name,
                connector="relay",
                slot=completed.slot,
                owner=completed.owner,
            )
            conn_state = RelayConnectionState(
                connection=conn,
                vendor=vendor,
                catalog=catalog,
            )
            self._engine.register_connection(conn_state)
        except Exception as exc:
            # H2: Never delete a slot that a registered connection uses.
            if not self._engine.is_slot_in_use(completed.slot):
                try:
                    self._safe_writer.delete(completed.slot)
                except Exception:
                    pass
            if isinstance(exc, ValueError) and str(exc) == "connection already exists":
                raise ConnectError("connection_already_exists") from None
            raise

        return conn_state

    def relist(self, name: str) -> list[ChangeNote]:
        """Re-fetch tools for connection `name` and update pins / holds."""
        if not valid_connection_name(name):
            raise ValueError("invalid connection name")
        return self._engine.relist_connection(name)

    def approve_change(self, name: str, tool: str) -> RelayToolRecord:
        """Accept a changed or added tool's pin on connection `name`."""
        if not valid_connection_name(name):
            raise ValueError("invalid connection name")
        if not isinstance(tool, str) or not tool:
            raise ValueError("invalid tool name")
        return self._engine.approve_tool_change(name, tool)

    def disconnect(self, name: str) -> None:
        """Remove connection `name` (or an orphan slot with no live record, M9)."""
        if not valid_connection_name(name):
            raise ValueError("invalid connection name")
        self._oauth.release_reservation(name)
        removed = self._engine.remove_connection(name)
        slot = slot_for_connection(name)
        if removed is not None:
            self._safe_writer.delete(removed.connection.slot)
            return
        if self._safe.describe(slot).is_set:
            self._safe_writer.delete(slot)
            return
        raise KeyError("unknown connection")


# --------------------------------------------------- Top-level convenience API


def begin_connect(
    person: str,
    vendor_or_url: str,
    *,
    name: str | None = None,
    private: bool = False,
    admin: bool = True,
    relay: RelayConnect,
) -> ConnectStart:
    return relay.begin_connect(
        person,
        vendor_or_url,
        name=name,
        private=private,
        admin=admin,
    )


def finish_connect(
    state: str,
    code: str,
    iss: str | None = None,
    *,
    person: str | None = None,
    enforce_person: bool = False,
    relay: RelayConnect,
) -> RelayConnectionState:
    return relay.finish_connect(
        state,
        code,
        iss=iss,
        person=person,
        enforce_person=enforce_person,
    )


def relist(name: str, *, relay: RelayConnect) -> list[ChangeNote]:
    return relay.relist(name)


def approve_change(name: str, tool: str, *, relay: RelayConnect) -> RelayToolRecord:
    return relay.approve_change(name, tool)


def disconnect(name: str, *, relay: RelayConnect) -> None:
    relay.disconnect(name)
