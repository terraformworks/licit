"""Connection lifecycle for Licit's MCP relay (`licit connect <vendor>`).

Inferred · Builder E, 16 Dec 2026.
- `begin_connect`, `finish_connect`, `relist`, `approve_change`, `disconnect`.
- Validates connection names (`ports.CONNECTION_NAME_RE`), person names and
  safe slots (`relay-<name>`), manages private ownership, and keeps secrets
  inside `OAuthManager` / `SafeWriter`.
"""

from __future__ import annotations

from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path

from licit.ports import (
    Connection,
    Safe,
    SafeWriter,
    valid_connection_name,
    valid_person,
    valid_slot,
)

from .catalog import ChangeNote, ConnectionCatalog, RelayToolRecord
from .engine import RelayConnectionState, RelayEngine
from .oauth import OAuthManager
from .vendors import RegistryFetch, Vendor, find


class ConnectError(Exception):
    """Sanitized connection lifecycle failure."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason

    def __repr__(self) -> str:
        return f"{self.__class__.__name__}({self.reason!r})"


class VendorNotFoundError(ConnectError):
    """Could not find an official or valid remote MCP server for the target."""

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
    """Coordinates vendor lookup, OAuth sign-in, tool pinning and `RelayEngine`."""

    def __init__(
        self,
        *,
        safe: Safe,
        safe_writer: SafeWriter,
        oauth: OAuthManager,
        engine: RelayEngine,
        registry_fetch: RegistryFetch | None = None,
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
        self._registry_fetch = registry_fetch
        self._vendors_path = vendors_path
        self._extra_listed = tuple(extra_listed_vendors)
        self._allow_loopback_http = bool(allow_loopback_http)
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
    ) -> ConnectStart:
        """Find `vendor_or_url`, register OAuth client and return consent URL + state."""
        if not valid_person(person):
            raise ValueError("invalid person")
        if not isinstance(private, bool):
            raise TypeError("private must be a bool")

        vendor = find(
            vendor_or_url,
            fetch=self._registry_fetch,
            vendors_path=self._vendors_path,
            extra_listed=self._extra_listed,
            allow_loopback_http=self._allow_loopback_http,
        )
        if vendor is None:
            raise VendorNotFoundError()

        conn_name = vendor.name if name is None else name
        if not valid_connection_name(conn_name):
            raise ValueError("invalid connection name")
        if self._engine.get_connection(conn_name) is not None:
            raise ConnectError("connection_already_exists")

        slot = slot_for_connection(conn_name)
        owner = person if private else None
        auth_url, state = self._oauth.begin(
            person=person,
            connection_name=conn_name,
            slot=slot,
            owner=owner,
            mcp_url=vendor.mcp_url,
            vendor_name=vendor.name,
            vendor_domain=vendor.domain,
            listed=vendor.listed,
        )
        return ConnectStart(
            authorization_url=auth_url,
            state=state,
            name=conn_name,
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
        """Complete OAuth callback, fetch and pin initial tools, and register connection."""
        completed = self._oauth.finish(
            state,
            code,
            iss=iss,
            person=person,
            enforce_person=enforce_person,
        )
        if self._engine.get_connection(completed.connection_name) is not None:
            self._safe_writer.delete(completed.slot)
            raise ConnectError("connection_already_exists")

        vendor = Vendor(
            name=completed.vendor_name,
            domain=completed.vendor_domain,
            mcp_url=completed.resource,
            listed=completed.listed,
            source="list" if completed.listed else "url",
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
                listed=vendor.listed,
            )
        except Exception:
            try:
                self._safe_writer.delete(completed.slot)
            except Exception:
                pass
            raise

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
        return conn_state

    def relist(self, name: str) -> list[ChangeNote]:
        """Re-fetch tools for connection `name` and update pins / holds."""
        if not valid_connection_name(name):
            raise ValueError("invalid connection name")
        return self._engine.relist_connection(name)

    def approve_change(self, name: str, tool: str) -> RelayToolRecord:
        """Accept a changed or added tool's pin on an unlisted server connection."""
        if not valid_connection_name(name):
            raise ValueError("invalid connection name")
        if not isinstance(tool, str) or not tool:
            raise ValueError("invalid tool name")
        return self._engine.approve_tool_change(name, tool)

    def disconnect(self, name: str) -> None:
        """Remove connection `name` and delete its credential slot from the safe."""
        if not valid_connection_name(name):
            raise ValueError("invalid connection name")
        removed = self._engine.remove_connection(name)
        if removed is None:
            raise KeyError("unknown connection")
        self._safe_writer.delete(removed.connection.slot)


# --------------------------------------------------- Top-level convenience API


def begin_connect(
    person: str,
    vendor_or_url: str,
    *,
    name: str | None = None,
    private: bool = False,
    relay: RelayConnect,
) -> ConnectStart:
    return relay.begin_connect(person, vendor_or_url, name=name, private=private)


def finish_connect(
    state: str,
    code: str,
    iss: str | None = None,
    *,
    relay: RelayConnect,
) -> RelayConnectionState:
    return relay.finish_connect(state, code, iss=iss)


def relist(name: str, *, relay: RelayConnect) -> list[ChangeNote]:
    return relay.relist(name)


def approve_change(name: str, tool: str, *, relay: RelayConnect) -> RelayToolRecord:
    return relay.approve_change(name, tool)


def disconnect(name: str, *, relay: RelayConnect) -> None:
    relay.disconnect(name)
