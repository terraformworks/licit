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

import threading
import urllib.parse
from collections.abc import Iterator, Mapping, Sequence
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

from .catalog import ALLOW_CHOICES, ChangeNote, ConnectionCatalog, RelayToolRecord
from .engine import RelayConnectionState, RelayEngine
from .mcp_client import (
    AddressError,
    Resolver,
    canonical_json,
    canonical_resource_url,
    check_key_headers,
    resolve_and_check_url,
)
from .oauth import OAuthManager, PendingAuth, PreRegisteredClient
from .vendors import Vendor, find, is_valid_domain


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


def check_owner_target(
    url: str,
    *,
    allow_loopback_http: bool = False,
    resolver: Resolver | None = None,
) -> str:
    """Check an address a person typed for a server they connect themselves.

    https only, no user name or password, no query or fragment, a DNS host name (not an
    IP literal), and every address the name resolves to must be public. Only dev mode
    accepts `http://127.0.0.1:<port>`. The relay repeats the address check on every
    request it makes and refuses every redirect. Raises `AddressError`.
    """
    if not isinstance(url, str) or "://" not in url:
        raise AddressError("https_required")
    norm = canonical_resource_url(url, allow_loopback_http=allow_loopback_http)
    host = (urllib.parse.urlsplit(norm).hostname or "").lower()
    loopback_dev = allow_loopback_http and host == "127.0.0.1"
    if not loopback_dev and not is_valid_domain(host):
        raise AddressError("public_host_required")
    resolve_and_check_url(
        norm, allow_loopback_http=allow_loopback_http, allow_query=False, resolver=resolver
    )
    return norm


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
        resolver: Resolver | None = None,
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
        self._resolver = resolver
        # connection id -> (allow, owner_added) for an OAuth connect waiting for its callback.
        self._pending_meta: dict[str, tuple[str, bool]] = {}
        # Held while checking a slot is free and writing it, so two connects can't share one.
        self._slot_guard = threading.Lock()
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
        any_url: bool = False,
        allow: str = "read",
        own_client: PreRegisteredClient | None = None,
    ) -> ConnectStart:
        """Resolve the server, reserve ID, register (or use the person's own) OAuth client.

        `any_url` is set only for a person connecting from the console: then an https
        address that is not on the packaged list may be connected (checked by
        `check_owner_target`). Agents' `licit connect` keeps listed vendors only.
        """
        if not valid_person(person):
            raise ValueError("invalid person")
        if not isinstance(private, bool):
            raise TypeError("private must be a bool")
        if not isinstance(admin, bool):
            raise TypeError("admin must be a bool")
        if not isinstance(any_url, bool) or allow not in ALLOW_CHOICES:
            raise ValueError("invalid any_url or allow")

        vendor = self._resolve(vendor_or_url, name=name, any_url=any_url)
        conn_id, owner = self._connection_id(person, vendor, name, private, admin)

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
            listed=vendor.listed,
            requested_scopes=vendor.scopes,
            allow_unlisted=any_url,
            own_client=own_client,
        )
        with self._slot_guard:
            for stale in [k for k in self._pending_meta if not self._oauth.is_reserved(k)]:
                self._pending_meta.pop(stale, None)
            self._pending_meta[conn_id] = (allow, any_url)
        return ConnectStart(
            authorization_url=auth_url,
            state=state,
            name=conn_id,
            slot=slot,
            owner=owner,
            vendor=vendor,
        )

    def _resolve(self, target: str, *, name: str | None, any_url: bool) -> Vendor:
        vendor = find(
            target,
            vendors_path=self._vendors_path,
            extra_listed=self._extra_listed,
            allow_loopback_http=self._allow_loopback_http,
        )
        if vendor is not None and vendor.listed:
            return vendor
        if not any_url or "://" not in target.strip():
            raise VendorNotFoundError()
        url = check_owner_target(
            target.strip(),
            allow_loopback_http=self._allow_loopback_http,
            resolver=self._resolver,
        )
        host = (urllib.parse.urlsplit(url).hostname or "").lower()
        return Vendor(
            name=name if name is not None else "server",
            domain=host,
            mcp_url=url,
            listed=False,
            source="url",
        )

    @staticmethod
    def _connection_id(
        person: str, vendor: Vendor, name: str | None, private: bool, admin: bool
    ) -> tuple[str, str | None]:
        base_name = vendor.name if name is None else name
        if private:
            return private_connection_id(base_name, person), person
        if not admin:
            raise Denied()
        if not valid_shared_name(base_name):
            raise ValueError("invalid shared connection name")
        return base_name, None

    def connect_direct(
        self,
        person: str,
        target: str,
        *,
        name: str | None,
        private: bool,
        admin: bool,
        auth: str,
        headers: Mapping[str, str] | None = None,
        allow: str = "read",
    ) -> RelayConnectionState:
        """Connect a server that takes a key in a request header (`headers`) or no sign-in.

        The server is checked (discover and list its tools) with the key held in memory;
        only then is the key written to the safe and the connection registered. Only
        header names are kept in the connection record.
        """
        if not valid_person(person):
            raise ValueError("invalid person")
        if not isinstance(private, bool) or not isinstance(admin, bool):
            raise TypeError("private and admin must be bools")
        if auth not in ("headers", "none") or allow not in ALLOW_CHOICES:
            raise ValueError("invalid auth or allow")
        key_headers = check_key_headers(headers) if auth == "headers" else None
        if auth == "none" and headers:
            raise ValueError("no headers for auth none")

        vendor = self._resolve(target, name=name, any_url=True)
        conn_id, owner = self._connection_id(person, vendor, name, private, admin)
        slot = slot_for_connection(conn_id)
        if self._engine.has_connection_or_slot(conn_id, slot) or self._oauth.is_reserved(conn_id):
            raise ConnectError("connection_already_exists")

        client = self._engine.make_client(
            slot, vendor.mcp_url, owner=owner, auth=auth, key_headers=key_headers
        )
        _ = client.discover()
        tools = client.list_tools()
        del client

        slot_doc: dict[str, object] = {"v": 1, "kind": auth, "resource": vendor.mcp_url}
        if key_headers is not None:
            slot_doc["headers"] = key_headers
        catalog = ConnectionCatalog(
            conn_id, tools, listed=vendor.listed, owner_added=True, allow=allow
        )
        state = RelayConnectionState(
            connection=Connection(name=conn_id, connector="relay", slot=slot, owner=owner),
            vendor=vendor,
            catalog=catalog,
            auth=auth,
            header_names=tuple(sorted(key_headers)) if key_headers else (),
        )
        with self._slot_guard:
            if (
                self._engine.has_connection_or_slot(conn_id, slot)
                or self._oauth.is_reserved(conn_id)
                or self._safe.describe(slot).is_set
            ):
                raise ConnectError("connection_already_exists")
            self._safe_writer.put(slot, canonical_json(slot_doc).decode("ascii"), owner=owner)
            del slot_doc, key_headers
            try:
                self._engine.register_connection(state)
            except Exception:
                if not self._engine.is_slot_in_use(slot):
                    try:
                        self._safe_writer.delete(slot)
                    except Exception:
                        pass
                raise ConnectError("connection_already_exists") from None
        return state

    def set_allow(self, name: str, allow: str) -> RelayConnectionState:
        if not valid_connection_name(name):
            raise ValueError("invalid connection name")
        return self._engine.set_allow(name, allow)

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

        with self._slot_guard:
            allow, owner_added = self._pending_meta.pop(completed.connection_name, ("read", False))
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
            listed=bool(completed.listed),
            source="list" if completed.listed else "url",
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
                listed=bool(completed.listed),
                owner_added=owner_added,
                allow=allow,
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
                auth="oauth",
                client_id=completed.client_id,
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
