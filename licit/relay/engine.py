"""RelayEngine: `licit.ports.Engine` and signed control dispatch for MCP relay.

Inferred · Builder E, 16 Dec 2026 (updated for rulings F-03, F-04 and F-07).
- Enforces connection existence, private connection ownership, offered status
  and accepted tool pin match (`denied` otherwise). Ignores `grant.workspace`
  and `grant.resources` (F-03).
- Reads `Safe` slots with `owner=connection.owner` everywhere so a private slot
  cannot be opened as a shared one (F-07).
- Exposes `control(action, person, params) -> BrokerReply` for `begin_connect`,
  `finish_connect`, `relist`, `approve_change`, `disconnect` and
  `client_metadata` without opening any public route on the relay (F-03).
- Never raises and never leaks credentials, headers or exception text.
"""

from __future__ import annotations

import math
import threading
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

from connectors.base import (
    MAX_TEXT,
    Denied,
    Invalid,
    Unavailable,
    check_arguments,
)
from licit.ports import (
    AdmittedFrame,
    BrokerReply,
    Connection,
    ControlEngine,
    Engine,
    Safe,
    SafeWriter,
    valid_connection_name,
    valid_person,
)

from .catalog import ChangeNote, ConnectionCatalog, RelayToolRecord
from .mcp_client import (
    DEFAULT_MAX_PAGES,
    DEFAULT_MAX_RESPONSE_BYTES,
    DEFAULT_MAX_TOOLS,
    DEFAULT_TIMEOUT_S,
    AddressError,
    AuthRequiredError,
    McpClient,
    McpError,
    Resolver,
    canonical_json,
)
from .oauth import (
    OAuthError,
    OAuthManager,
    TokenBindingError,
    client_metadata_document,
)
from .vendors import RegistryFetch, Vendor

if TYPE_CHECKING:
    from .connect import RelayConnect

_TRUNCATED_SUFFIX = "\n[truncated]"
CONTROL_ACTIONS: frozenset[str] = frozenset(
    {
        "begin_connect",
        "finish_connect",
        "relist",
        "approve_change",
        "disconnect",
        "client_metadata",
    }
)


def clip_to_max_text(text: str, *, limit: int = MAX_TEXT) -> str:
    """Clip `text` so the returned string (including suffix) never exceeds `limit`."""
    cleaned = text.replace("\x00", "")
    if len(cleaned) <= limit:
        return cleaned
    if limit <= len(_TRUNCATED_SUFFIX):
        return cleaned[:limit]
    keep = limit - len(_TRUNCATED_SUFFIX)
    return cleaned[:keep] + _TRUNCATED_SUFFIX


def _sanitize_json_value(value: Any, *, depth: int = 0) -> Any:
    if depth > 24:
        raise ValueError("structured_content_too_deep")
    if value is None or isinstance(value, bool):
        return value
    if type(value) is int:
        return value
    if type(value) is float:
        if not math.isfinite(value):
            raise ValueError("non_finite_float")
        return value
    if isinstance(value, str):
        return value.replace("\x00", "")
    if isinstance(value, list):
        return [_sanitize_json_value(item, depth=depth + 1) for item in value]
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for k, v in value.items():
            if not isinstance(k, str):
                raise ValueError("non_string_key")
            out[k.replace("\x00", "")] = _sanitize_json_value(v, depth=depth + 1)
        return out
    raise ValueError("unsupported_json_type")


def _extract_content_text(content: Any) -> str:
    if not isinstance(content, list):
        return ""
    parts: list[str] = []
    for block in content:
        if not isinstance(block, Mapping):
            continue
        if block.get("type") == "text" and isinstance(block.get("text"), str):
            parts.append(block["text"])
    return "\n".join(parts)


def shape_vendor_reply(vendor_result: Mapping[str, Any]) -> dict[str, Any]:
    """Turn a remote MCP `tools/call` result into a bounded, safe data dict."""
    raw_text = _extract_content_text(vendor_result.get("content"))
    clipped = clip_to_max_text(raw_text, limit=MAX_TEXT)
    if vendor_result.get("isError") is True:
        return {"is_error": True, "text": clipped}

    out: dict[str, Any] = {"is_error": False, "text": clipped}
    sc = vendor_result.get("structuredContent")
    if isinstance(sc, dict):
        try:
            clean_sc = _sanitize_json_value(sc)
            encoded = canonical_json(clean_sc)
        except (ValueError, TypeError):
            clean_sc = None
            encoded = b""
        if isinstance(clean_sc, dict) and len(encoded) <= MAX_TEXT:
            out["structuredContent"] = clean_sc
    return out


@dataclass
class RelayConnectionState:
    connection: Connection
    vendor: Vendor
    catalog: ConnectionCatalog

    def __repr__(self) -> str:
        return (
            f"RelayConnectionState(name={self.connection.name!r}, "
            f"vendor={self.vendor.name!r}, listed={self.vendor.listed!r})"
        )


class _EngineCatalogView:
    """Live `core.mcp.CatalogProtocol` adapter over a `RelayEngine`."""

    def __init__(self, engine: RelayEngine) -> None:
        self._engine = engine

    @property
    def operations(self) -> dict[str, RelayToolRecord]:
        return self._engine.offered_operations()

    def entry(self, name: str) -> RelayToolRecord | None:
        return self._engine.offered_operations().get(name)

    def operation_names(self) -> frozenset[str]:
        return frozenset(self._engine.offered_operations())


class RelayEngine(Engine, ControlEngine):
    """Runs admitted frames and signed control actions for connected MCP servers."""

    def __init__(
        self,
        *,
        safe: Safe,
        oauth: OAuthManager,
        safe_writer: SafeWriter | None = None,
        registry_fetch: RegistryFetch | None = None,
        vendors_path: Path | str | None = None,
        extra_listed_vendors: Sequence[Vendor] = (),
        timeout: float = DEFAULT_TIMEOUT_S,
        max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
        max_pages: int = DEFAULT_MAX_PAGES,
        max_tools: int = DEFAULT_MAX_TOOLS,
        allow_loopback_http: bool = False,
        resolver: Resolver | None = None,
    ) -> None:
        if not isinstance(safe, Safe):
            raise TypeError("safe must implement ports.Safe")
        if not isinstance(oauth, OAuthManager):
            raise TypeError("oauth must be an OAuthManager")
        if safe_writer is not None and not isinstance(safe_writer, SafeWriter):
            raise TypeError("safe_writer must implement ports.SafeWriter")
        if not isinstance(timeout, (int, float)) or isinstance(timeout, bool) or timeout <= 0:
            raise ValueError("timeout must be positive")
        if type(max_response_bytes) is not int or max_response_bytes <= 0:
            raise ValueError("max_response_bytes must be a positive integer")
        if type(max_pages) is not int or max_pages <= 0:
            raise ValueError("max_pages must be a positive integer")
        if type(max_tools) is not int or max_tools <= 0:
            raise ValueError("max_tools must be a positive integer")

        self._safe = safe
        self._oauth = oauth
        self._timeout = float(timeout)
        self._max_response_bytes = max_response_bytes
        self._max_pages = max_pages
        self._max_tools = max_tools
        self._allow_loopback_http = bool(allow_loopback_http)
        self._resolver = resolver
        self._lock = threading.RLock()
        self._connections: dict[str, RelayConnectionState] = {}
        self._controller: RelayConnect | None = None

        if safe_writer is not None:
            from .connect import RelayConnect

            self._controller = RelayConnect(
                safe=safe,
                safe_writer=safe_writer,
                oauth=oauth,
                engine=self,
                registry_fetch=registry_fetch,
                vendors_path=vendors_path,
                extra_listed_vendors=extra_listed_vendors,
                allow_loopback_http=self._allow_loopback_http,
            )

    def __repr__(self) -> str:
        with self._lock:
            names = sorted(self._connections)
        return f"RelayEngine(connections={names!r})"

    @property
    def catalog(self) -> _EngineCatalogView:
        return _EngineCatalogView(self)

    def attach_controller(self, controller: RelayConnect) -> None:
        with self._lock:
            self._controller = controller

    def make_client(
        self,
        slot: str,
        mcp_url: str,
        *,
        owner: str | None = None,
    ) -> McpClient:
        """Build a remote `McpClient` bound strictly to `(slot, mcp_url, owner)`."""
        return McpClient(
            mcp_url,
            credential=lambda: self._oauth.credential_for_url(slot, mcp_url, owner=owner),
            timeout=self._timeout,
            max_response_bytes=self._max_response_bytes,
            max_pages=self._max_pages,
            max_tools=self._max_tools,
            allow_loopback_http=self._allow_loopback_http,
            resolver=self._resolver,
        )

    def register_connection(self, state: RelayConnectionState) -> None:
        if not isinstance(state, RelayConnectionState):
            raise TypeError("state must be a RelayConnectionState")
        if state.connection.connector != "relay":
            raise ValueError("relay connections must have connector='relay'")
        with self._lock:
            self._connections[state.connection.name] = state

    def remove_connection(self, name: str) -> RelayConnectionState | None:
        with self._lock:
            return self._connections.pop(name, None)

    def get_connection(self, name: str) -> RelayConnectionState | None:
        with self._lock:
            return self._connections.get(name)

    def offered_operations(self) -> dict[str, RelayToolRecord]:
        with self._lock:
            states = list(self._connections.values())
        merged: dict[str, RelayToolRecord] = {}
        for st in states:
            for op_name, rec in st.catalog.offered_operations().items():
                if rec.is_offered and not rec.operation.effect:
                    merged[op_name] = rec
        return merged

    def call_with_single_refresh(
        self,
        slot: str,
        mcp_url: str,
        action: Any,
        *,
        owner: str | None = None,
    ) -> Any:
        """Run `action(client)`, refreshing `(slot, owner)` at most once on expiry or 401."""
        refreshed = False
        if self._oauth.is_expired(slot, owner=owner):
            self._oauth.refresh(slot, expected_resource=mcp_url, owner=owner)
            refreshed = True

        client = self.make_client(slot, mcp_url, owner=owner)
        try:
            return action(client)
        except AuthRequiredError:
            if refreshed:
                raise
            self._oauth.refresh(slot, expected_resource=mcp_url, owner=owner)
            retry_client = self.make_client(slot, mcp_url, owner=owner)
            return action(retry_client)

    def relist_connection(self, name: str) -> list[ChangeNote]:
        state = self.get_connection(name)
        if state is None:
            raise KeyError("unknown connection")
        tools = self.call_with_single_refresh(
            state.connection.slot,
            state.vendor.mcp_url,
            lambda client: client.list_tools(),
            owner=state.connection.owner,
        )
        with self._lock:
            current = self._connections.get(name)
            if current is None:
                raise KeyError("unknown connection")
            return current.catalog.relist(tools)

    def approve_tool_change(self, name: str, tool: str) -> RelayToolRecord:
        with self._lock:
            state = self._connections.get(name)
            if state is None:
                raise KeyError("unknown connection")
            return state.catalog.approve_change(tool)

    def describe(self) -> dict[str, Any]:
        """Return connection descriptions in the broker shape; never reads credentials."""
        with self._lock:
            items = sorted(self._connections.items())

        connections_out: list[dict[str, Any]] = []
        for _, state in items:
            try:
                slot_info = self._safe.describe(state.connection.slot)
                slot_set = bool(slot_info.is_set and slot_info.owner == state.connection.owner)
            except Exception:
                slot_set = False
            with self._lock:
                ops = [rec.mcp_schema() for rec in state.catalog.offered_records()]
                held = [
                    {"tool": h.tool, "reason": h.reason}
                    for h in state.catalog.held_tools()
                ]
            connections_out.append(
                {
                    "name": state.connection.name,
                    "connector": "relay",
                    "owner": state.connection.owner,
                    "slot_set": slot_set,
                    "operations": ops,
                    "held": held,
                    "vendor": state.vendor.name,
                    "listed": state.vendor.listed,
                }
            )
        return {"connections": connections_out}

    def control(
        self,
        action: str,
        person: str | None,
        params: dict[str, Any],
    ) -> BrokerReply:
        """Handle one front-verified control action (F-03). Never raises or returns secrets."""
        try:
            from .connect import ConnectError, VendorNotFoundError

            if not isinstance(action, str) or action not in CONTROL_ACTIONS:
                return BrokerReply.denied()
            if person is not None and not valid_person(person):
                return BrokerReply.denied()
            if not isinstance(params, dict):
                return BrokerReply.invalid()

            if action == "client_metadata":
                if set(params) - {"public_url", "redirect_uris", "client_name"}:
                    return BrokerReply.invalid()
                pub_url = params.get("public_url", self._oauth.public_url)
                if not isinstance(pub_url, str) or not pub_url:
                    return BrokerReply.invalid()
                redirect_uris = params.get("redirect_uris")
                if redirect_uris is not None and (
                    not isinstance(redirect_uris, list)
                    or not all(isinstance(u, str) for u in redirect_uris)
                ):
                    return BrokerReply.invalid()
                client_name = params.get("client_name", "Licit")
                if not isinstance(client_name, str):
                    return BrokerReply.invalid()
                try:
                    doc = client_metadata_document(
                        pub_url,
                        redirect_uris=redirect_uris,
                        client_name=client_name,
                    )
                except (ValueError, TypeError, AddressError):
                    return BrokerReply.invalid()
                return BrokerReply(ok=True, result=doc)

            with self._lock:
                controller = self._controller
            if controller is None:
                return BrokerReply.unavailable(reason="broker_fault")

            if action == "begin_connect":
                if person is None:
                    return BrokerReply.denied()
                if set(params) - {
                    "target",
                    "vendor_or_url",
                    "vendor",
                    "name",
                    "private",
                }:
                    return BrokerReply.invalid()
                provided_targets = [
                    params[k]
                    for k in ("target", "vendor_or_url", "vendor")
                    if k in params and params[k] is not None
                ]
                if not provided_targets or len(set(map(str, provided_targets))) != 1:
                    return BrokerReply.invalid()
                target = provided_targets[0]
                if not isinstance(target, str) or not target.strip():
                    return BrokerReply.invalid()
                name = params.get("name")
                if name is not None and not valid_connection_name(name):
                    return BrokerReply.invalid()
                private = params.get("private", False)
                if not isinstance(private, bool):
                    return BrokerReply.invalid()
                if isinstance(name, str):
                    existing = self.get_connection(name)
                    if (
                        existing is not None
                        and existing.connection.owner is not None
                        and existing.connection.owner != person
                    ):
                        return BrokerReply.denied()
                try:
                    start = controller.begin_connect(
                        person, target, name=name, private=private
                    )
                except (VendorNotFoundError, AddressError, ValueError, TypeError):
                    return BrokerReply.invalid()
                except ConnectError:
                    return BrokerReply.denied()
                except (OAuthError, McpError, Unavailable):
                    return BrokerReply.unavailable()
                return BrokerReply(
                    ok=True,
                    result={
                        "authorization_url": start.authorization_url,
                        "state": start.state,
                        "name": start.name,
                        "slot": start.slot,
                        "owner": start.owner,
                        "vendor": start.vendor.name,
                        "listed": start.vendor.listed,
                    },
                )

            if action == "finish_connect":
                if set(params) - {"state", "code", "iss"}:
                    return BrokerReply.invalid()
                state_val = params.get("state")
                code_val = params.get("code")
                iss_val = params.get("iss")
                if (
                    not isinstance(state_val, str)
                    or not state_val
                    or not isinstance(code_val, str)
                    or not code_val
                    or (iss_val is not None and not isinstance(iss_val, str))
                ):
                    return BrokerReply.invalid()
                try:
                    conn_state = controller.finish_connect(
                        state_val,
                        code_val,
                        iss=iss_val,
                        person=person,
                        enforce_person=True,
                    )
                except (Denied, ConnectError, TokenBindingError):
                    return BrokerReply.denied()
                except OAuthError as exc:
                    if exc.reason in (
                        "unknown_or_used_state",
                        "expired_state",
                        "callback_issuer_mismatch",
                    ):
                        return BrokerReply.denied()
                    if exc.reason in ("invalid_state", "invalid_code"):
                        return BrokerReply.invalid()
                    return BrokerReply.unavailable()
                except (AddressError, ValueError, TypeError):
                    return BrokerReply.invalid()
                except (McpError, Unavailable):
                    return BrokerReply.unavailable()
                return BrokerReply(
                    ok=True,
                    result={
                        "name": conn_state.connection.name,
                        "connector": "relay",
                        "owner": conn_state.connection.owner,
                        "vendor": conn_state.vendor.name,
                        "listed": conn_state.vendor.listed,
                        "operations": [
                            rec.mcp_schema()
                            for rec in conn_state.catalog.offered_records()
                        ],
                        "held": [
                            {"tool": h.tool, "reason": h.reason}
                            for h in conn_state.catalog.held_tools()
                        ],
                    },
                )

            if action == "relist":
                if not set(params) or set(params) - {"name", "connection"}:
                    return BrokerReply.invalid()
                name = params.get("name", params.get("connection"))
                if not valid_connection_name(name):
                    return BrokerReply.invalid()
                assert isinstance(name, str)
                conn_state = self.get_connection(name)
                if conn_state is None:
                    return BrokerReply.denied()
                if (
                    conn_state.connection.owner is not None
                    and person != conn_state.connection.owner
                ):
                    return BrokerReply.denied()
                try:
                    notes = controller.relist(name)
                except (Denied, TokenBindingError, KeyError):
                    return BrokerReply.denied()
                except (AuthRequiredError, OAuthError, McpError, Unavailable):
                    return BrokerReply.unavailable()
                return BrokerReply(
                    ok=True,
                    result={
                        "name": name,
                        "changes": [
                            {"tool": n.tool, "kind": n.kind} for n in notes
                        ],
                        "operations": [
                            rec.mcp_schema()
                            for rec in conn_state.catalog.offered_records()
                        ],
                        "held": [
                            {"tool": h.tool, "reason": h.reason}
                            for h in conn_state.catalog.held_tools()
                        ],
                    },
                )

            if action == "approve_change":
                if set(params) - {"name", "connection", "tool"} or "tool" not in params:
                    return BrokerReply.invalid()
                name = params.get("name", params.get("connection"))
                tool = params.get("tool")
                if (
                    not valid_connection_name(name)
                    or not isinstance(tool, str)
                    or not tool
                ):
                    return BrokerReply.invalid()
                assert isinstance(name, str)
                conn_state = self.get_connection(name)
                if conn_state is None:
                    return BrokerReply.denied()
                if (
                    conn_state.connection.owner is not None
                    and person != conn_state.connection.owner
                ):
                    return BrokerReply.denied()
                try:
                    rec = controller.approve_change(name, tool)
                except KeyError:
                    return BrokerReply.invalid()
                return BrokerReply(
                    ok=True,
                    result={
                        "name": name,
                        "tool": rec.vendor_tool_name,
                        "offered": rec.is_offered,
                        "held_reason": rec.held_reason,
                    },
                )

            # action == "disconnect"
            if not set(params) or set(params) - {"name", "connection"}:
                return BrokerReply.invalid()
            name = params.get("name", params.get("connection"))
            if not valid_connection_name(name):
                return BrokerReply.invalid()
            assert isinstance(name, str)
            conn_state = self.get_connection(name)
            if conn_state is None:
                return BrokerReply.denied()
            if (
                conn_state.connection.owner is not None
                and person != conn_state.connection.owner
            ):
                return BrokerReply.denied()
            try:
                controller.disconnect(name)
            except KeyError:
                return BrokerReply.denied()
            return BrokerReply(ok=True, result={"name": name, "disconnected": True})
        except Exception:
            return BrokerReply.unavailable(reason="broker_fault")

    def handle(self, frame: AdmittedFrame) -> BrokerReply:
        """Execute one admitted operation frame. Never raises."""
        try:
            if not isinstance(frame, AdmittedFrame):
                return BrokerReply.denied()
            if frame.principal != frame.grant.principal:
                return BrokerReply.denied()

            with self._lock:
                state = self._connections.get(frame.grant.provider)
                if state is None:
                    return BrokerReply.denied()
                if not state.connection.usable_by(frame.principal):
                    return BrokerReply.denied()
                if not state.connection.within_ceiling(frame.grant):
                    return BrokerReply.denied()
                rec = state.catalog.record_for_operation(frame.operation)
                if rec is None or rec.provider != state.connection.name:
                    return BrokerReply.denied()
                if not rec.is_offered or not rec.pin_matches or rec.operation.effect:
                    return BrokerReply.denied()
                slot = state.connection.slot
                owner = state.connection.owner
                mcp_url = state.vendor.mcp_url

            slot_state = self._safe.describe(slot)
            if slot_state.is_set and slot_state.owner != owner:
                return BrokerReply.denied()

            try:
                check_arguments(rec.operation, frame.arguments)
                vendor_args = rec.map_arguments(frame.arguments)
            except Invalid:
                return BrokerReply.invalid()

            try:
                vendor_result = self.call_with_single_refresh(
                    slot,
                    mcp_url,
                    lambda client: client.call_tool(rec.vendor_tool_name, vendor_args),
                    owner=owner,
                )
            except (TokenBindingError, Denied):
                return BrokerReply.denied()
            except (AuthRequiredError, OAuthError, McpError, Unavailable):
                return BrokerReply.unavailable()

            if not isinstance(vendor_result, Mapping):
                return BrokerReply.unavailable(reason="broker_fault")

            shaped = shape_vendor_reply(vendor_result)
            return BrokerReply(ok=True, result=shaped)
        except Exception:
            return BrokerReply.unavailable(reason="broker_fault")
