"""RelayEngine: `licit.ports.Engine`, `ControlEngine`, and `0600` record persistence.

Inferred · Builder E, 16 Dec 2026 (updated for fix round 1: B1, H2, M4, M5, M8, M9).
- Enforces connection existence, private connection ownership, `within_ceiling`,
  non-empty owner-matched safe slot, offered status and accepted tool pin match
  (`denied` otherwise).
- Reads `Safe` slots with `owner=connection.owner` everywhere and coordinates
  single-flight per-slot refresh via `OAuthManager` (F-07, M8).
- Persists non-secret connection records (name, owner, vendor, URL, accepted
  pins and held/failed-relist state) atomically in a `0600` file when
  `records_path` is supplied, restoring pins strictly from disk on restart and
  offering nothing when a connection's slot is empty (M9).
- Exposes `control(action, person, params) -> BrokerReply` enforcing `person`
  presence on all state-changing actions, per-owner private IDs, and
  `params.get("admin") is True` on shared connections (B1, H2, M4).
"""

from __future__ import annotations

import math
import os
import secrets
import stat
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
    belongs_to,
    is_private_id,
    valid_connection_name,
    valid_person,
    valid_shared_name,
    valid_slot,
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
    canonical_resource_url,
    strict_json_loads,
)
from .oauth import (
    OAuthError,
    OAuthManager,
    TokenBindingError,
    client_metadata_document,
)
from .vendors import Vendor

if TYPE_CHECKING:
    from .connect import RelayConnect

_TRUNCATED_SUFFIX = "\n[truncated]"
MAX_RECORDS_FILE_BYTES = 16 * 1024 * 1024
CONTROL_ACTIONS: frozenset[str] = frozenset(
    {
        "begin_connect",
        "finish_connect",
        "relist",
        "approve_change",
        "disconnect",
        "client_metadata",
        "connect_direct",
        "set_allow",
    }
)
AUTH_KINDS = frozenset({"oauth", "headers", "none"})
_RECORD_KEYS = frozenset(
    {
        "name", "slot", "owner", "workspace", "allowed_resources", "vendor",
        "relist_failed", "tools",
        # Added 16 Dec 2026 for owner-connected servers; all optional for older files.
        "auth", "header_names", "allow", "owner_added", "client_id",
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


# ------------------------------------------------ 0600 connection record store


def _read_records_file(
    path: Path,
    *,
    allow_loopback_http: bool,
) -> dict[str, RelayConnectionState]:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        return {}

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise PermissionError("relay records path must be a regular file")
        if (st.st_mode & 0o077) != 0:
            raise PermissionError("relay records file must have 0600 permissions")
        if st.st_size > MAX_RECORDS_FILE_BYTES:
            raise ValueError("relay records file exceeds size cap")
        chunks: list[bytes] = []
        total = 0
        while True:
            piece = os.read(fd, 65536)
            if not piece:
                break
            total += len(piece)
            if total > MAX_RECORDS_FILE_BYTES:
                raise ValueError("relay records file exceeds size cap")
            chunks.append(piece)
        raw = b"".join(chunks)
    finally:
        os.close(fd)

    doc = strict_json_loads(raw)
    if not isinstance(doc, dict) or doc.get("version") != 1:
        raise ValueError("unsupported relay records version")
    items = doc.get("connections")
    if not isinstance(items, list):
        raise ValueError("relay records missing connections list")

    loaded: dict[str, RelayConnectionState] = {}
    seen_slots: set[str] = set()
    for entry in items:
        if not isinstance(entry, dict) or set(entry) - _RECORD_KEYS:
            raise ValueError("malformed connection record")
        auth = entry.get("auth", "oauth")
        header_names_raw = entry.get("header_names", [])
        allow = entry.get("allow", "read")
        owner_added = entry.get("owner_added", False)
        client_id = entry.get("client_id")
        if auth not in AUTH_KINDS or allow not in ("read", "all"):
            raise ValueError("invalid persisted auth or allow")
        if not isinstance(owner_added, bool):
            raise ValueError("invalid persisted owner_added")
        if client_id is not None and (not isinstance(client_id, str) or not client_id):
            raise ValueError("invalid persisted client_id")
        if not isinstance(header_names_raw, list) or not all(
            isinstance(h, str) and h for h in header_names_raw
        ):
            raise ValueError("invalid persisted header_names")
        if (auth == "headers") != bool(header_names_raw):
            raise ValueError("header_names must match auth")

        name = entry.get("name")
        slot = entry.get("slot")
        owner = entry.get("owner")
        workspace = entry.get("workspace")
        raw_allowed = entry.get("allowed_resources")
        relist_failed = entry.get("relist_failed", False)
        vendor_obj = entry.get("vendor")
        tools_obj = entry.get("tools")

        if not valid_connection_name(name) or not valid_slot(slot):
            raise ValueError("invalid persisted connection or slot name")
        assert isinstance(name, str) and isinstance(slot, str)
        if slot != f"relay-{name}":
            raise ValueError("persisted slot must match connection name")
        if owner is None:
            if not valid_shared_name(name):
                raise ValueError("shared connection record has private ID shape")
        else:
            if not valid_person(owner) or not belongs_to(name, owner):
                raise ValueError("private connection record fails owner tag check")

        allowed_res: frozenset[str] | None
        if raw_allowed is None:
            allowed_res = None
        elif isinstance(raw_allowed, list) and raw_allowed and all(
            isinstance(r, str) and r.strip() for r in raw_allowed
        ):
            allowed_res = frozenset(raw_allowed)
        else:
            raise ValueError("invalid persisted allowed_resources")

        if not isinstance(vendor_obj, dict) or set(vendor_obj) - {
            "name",
            "domain",
            "mcp_url",
            "listed",
            "scopes",
        }:
            raise ValueError("invalid persisted vendor object")
        v_name = vendor_obj.get("name")
        v_domain = vendor_obj.get("domain")
        v_url = vendor_obj.get("mcp_url")
        v_listed = vendor_obj.get("listed")
        v_scopes_raw = vendor_obj.get("scopes")
        if (
            not isinstance(v_name, str)
            or not isinstance(v_domain, str)
            or not isinstance(v_url, str)
            or not isinstance(v_listed, bool)
            or (v_listed is False and not owner_added)
        ):
            raise ValueError("invalid persisted vendor fields")
        norm_url = canonical_resource_url(v_url, allow_loopback_http=allow_loopback_http)
        v_scopes: tuple[str, ...] | None
        if v_scopes_raw is None:
            v_scopes = None
        elif isinstance(v_scopes_raw, list) and all(isinstance(s, str) for s in v_scopes_raw):
            v_scopes = tuple(v_scopes_raw)
        else:
            raise ValueError("invalid persisted vendor scopes")

        vendor = Vendor(
            name=v_name,
            domain=v_domain,
            mcp_url=norm_url,
            listed=v_listed,
            source="list" if v_listed else "url",
            scopes=v_scopes,
        )
        if not isinstance(tools_obj, list):
            raise ValueError("invalid persisted tools list")

        catalog = ConnectionCatalog.from_persisted(
            name,
            tools_obj,
            listed=v_listed,
            relist_failed=relist_failed,
            owner_added=owner_added,
            allow=allow,
        )
        conn = Connection(
            name=name,
            connector="relay",
            slot=slot,
            owner=owner,
            workspace=workspace,
            allowed_resources=allowed_res,
        )
        if name in loaded or slot in seen_slots:
            raise ValueError("duplicate persisted connection or slot")
        seen_slots.add(slot)
        loaded[name] = RelayConnectionState(
            connection=conn,
            vendor=vendor,
            catalog=catalog,
            auth=auth,
            header_names=tuple(header_names_raw),
            client_id=client_id,
        )
    return loaded


def _write_records_file_atomic(
    path: Path,
    states: Mapping[str, RelayConnectionState],
) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    serialized_conns: list[dict[str, Any]] = []
    for _, st in sorted(states.items()):
        c = st.connection
        v = st.vendor
        serialized_conns.append(
            {
                "name": c.name,
                "slot": c.slot,
                "owner": c.owner,
                "workspace": c.workspace,
                "allowed_resources": (
                    sorted(c.allowed_resources)
                    if c.allowed_resources is not None
                    else None
                ),
                "vendor": {
                    "name": v.name,
                    "domain": v.domain,
                    "mcp_url": v.mcp_url,
                    "listed": bool(v.listed),
                    "scopes": list(v.scopes) if v.scopes is not None else None,
                },
                "relist_failed": st.catalog.relist_failed,
                "tools": st.catalog.to_persisted(),
                # Non-secret description only: names of key headers, never their values.
                "auth": st.auth,
                "header_names": list(st.header_names),
                "allow": st.catalog.allow,
                "owner_added": st.catalog.owner_added,
                "client_id": st.client_id,
            }
        )

    if path.is_symlink():
        raise PermissionError("relay records path must not be a symlink")
    payload = canonical_json({"version": 1, "connections": serialized_conns}) + b"\n"
    tmp_path = path.with_name(f".{path.name}.tmp-{secrets.token_hex(8)}")
    open_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(tmp_path, open_flags, 0o600)
    try:
        os.fchmod(fd, 0o600)
        view = memoryview(payload)
        written = 0
        while written < len(payload):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError("short write to relay records file")
            written += n
        os.fsync(fd)
    except BaseException:
        os.close(fd)
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise
    else:
        os.close(fd)

    try:
        os.replace(tmp_path, path)
    except BaseException:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def _own_client_from(raw: Any) -> Any:
    """`params["client"]` -> `PreRegisteredClient`, None when absent, False when malformed."""
    if raw is None:
        return None
    if not isinstance(raw, dict) or set(raw) - {"client_id", "client_secret"}:
        return False
    cid = raw.get("client_id")
    secret = raw.get("client_secret")
    if not isinstance(cid, str) or not (1 <= len(cid) <= 512) or any(
        not (0x21 <= ord(c) <= 0x7E) for c in cid
    ):
        return False
    if secret is not None and (
        not isinstance(secret, str)
        or not (1 <= len(secret) <= 2048)
        or any(not (0x21 <= ord(c) <= 0x7E) for c in secret)
    ):
        return False
    from .oauth import PreRegisteredClient

    return PreRegisteredClient(client_id=cid, client_credential=secret)


def _connection_result(state: RelayConnectionState) -> dict[str, Any]:
    """The non-secret reply for a connection: its operations and its held tools."""
    return {
        "name": state.connection.name,
        "connector": "relay",
        "owner": state.connection.owner,
        "vendor": state.vendor.name,
        "listed": state.vendor.listed,
        "allow": state.catalog.allow,
        "operations": [rec.mcp_schema() for rec in state.catalog.offered_records()],
        "held": [{"tool": h.tool, "reason": h.reason} for h in state.catalog.held_tools()],
    }


@dataclass
class RelayConnectionState:
    connection: Connection
    vendor: Vendor
    catalog: ConnectionCatalog
    # How the relay signs in to this server: "oauth" (bearer from the safe slot),
    # "headers" (a key in request headers, values only in the safe slot) or "none".
    auth: str = "oauth"
    header_names: tuple[str, ...] = ()
    client_id: str | None = None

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
        records_path: Path | str | None = None,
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
        self._records_path: Path | None = (
            Path(records_path) if records_path is not None else None
        )
        self._lock = threading.RLock()
        self._connections: dict[str, RelayConnectionState] = (
            _read_records_file(
                self._records_path, allow_loopback_http=self._allow_loopback_http
            )
            if self._records_path is not None
            else {}
        )
        self._controller: RelayConnect | None = None

        if safe_writer is not None:
            from .connect import RelayConnect

            self._controller = RelayConnect(
                safe=safe,
                safe_writer=safe_writer,
                oauth=oauth,
                engine=self,
                records_path=self._records_path,
                vendors_path=vendors_path,
                extra_listed_vendors=extra_listed_vendors,
                allow_loopback_http=self._allow_loopback_http,
                resolver=self._resolver,
            )

    def __repr__(self) -> str:
        with self._lock:
            names = sorted(self._connections)
        return f"RelayEngine(connections={names!r})"

    @property
    def catalog(self) -> _EngineCatalogView:
        return _EngineCatalogView(self)

    @property
    def records_path(self) -> Path | None:
        return self._records_path

    def configure_records_path(self, records_path: Path | str | None) -> None:
        if records_path is None:
            return
        resolved = Path(records_path)
        with self._lock:
            if self._records_path is not None and self._records_path != resolved:
                raise ValueError("conflicting records_path between RelayEngine and RelayConnect")
            if self._records_path is None:
                self._records_path = resolved
                if not self._connections:
                    self._connections = _read_records_file(
                        resolved, allow_loopback_http=self._allow_loopback_http
                    )

    def _persist_locked(self) -> None:
        if self._records_path is not None:
            _write_records_file_atomic(self._records_path, self._connections)

    def _slot_ready(self, conn: Connection) -> bool:
        try:
            info = self._safe.describe(conn.slot)
            return bool(info.is_set and info.owner == conn.owner)
        except Exception:
            return False

    def attach_controller(self, controller: RelayConnect) -> None:
        with self._lock:
            self._controller = controller

    def key_headers_for(self, slot: str, mcp_url: str, *, owner: str | None) -> dict[str, str]:
        """Read a key-in-header slot, bound to `mcp_url` and `owner`. Never logs values."""
        if not valid_slot(slot):
            raise Denied()
        raw = self._safe.read(slot, owner=owner)
        try:
            doc = strict_json_loads(raw)
        except ValueError:
            raise Unavailable() from None
        del raw
        if not isinstance(doc, dict) or doc.get("kind") != "headers":
            raise Unavailable()
        stored = doc.get("resource")
        if not isinstance(stored, str):
            raise Unavailable()
        want = canonical_resource_url(mcp_url, allow_loopback_http=self._allow_loopback_http)
        have = canonical_resource_url(stored, allow_loopback_http=self._allow_loopback_http)
        if want != have:
            raise TokenBindingError()
        headers = doc.get("headers")
        if not isinstance(headers, dict):
            raise Unavailable()
        return headers

    def make_client(
        self,
        slot: str,
        mcp_url: str,
        *,
        owner: str | None = None,
        on_credential_read: Any = None,
        auth: str = "oauth",
        key_headers: Mapping[str, str] | None = None,
    ) -> McpClient:
        """Build a remote `McpClient` bound strictly to `(slot, mcp_url, owner)`.

        `auth="headers"` reads the key headers from the slot at send time, or uses
        `key_headers` (held in memory only while a new connection is checked).
        `auth="none"` sends no credential.
        """
        if auth not in AUTH_KINDS:
            raise ValueError("unknown auth kind")
        if auth != "oauth":
            provider: Any = None
            if auth == "headers":
                if key_headers is not None:
                    fixed = dict(key_headers)

                    def provider() -> Mapping[str, str]:
                        return fixed
                else:

                    def provider() -> Mapping[str, str]:
                        return self.key_headers_for(slot, mcp_url, owner=owner)

            return McpClient(
                mcp_url,
                key_headers=provider,
                timeout=self._timeout,
                max_response_bytes=self._max_response_bytes,
                max_pages=self._max_pages,
                max_tools=self._max_tools,
                allow_loopback_http=self._allow_loopback_http,
                resolver=self._resolver,
            )

        def _cred() -> str:
            val = self._oauth.credential_for_url(slot, mcp_url, owner=owner)
            if on_credential_read is not None:
                on_credential_read(val)
            return val

        return McpClient(
            mcp_url,
            credential=_cred,
            timeout=self._timeout,
            max_response_bytes=self._max_response_bytes,
            max_pages=self._max_pages,
            max_tools=self._max_tools,
            allow_loopback_http=self._allow_loopback_http,
            resolver=self._resolver,
        )

    def has_connection_or_slot(self, name: str, slot: str) -> bool:
        with self._lock:
            if name in self._connections:
                return True
            return any(st.connection.slot == slot for st in self._connections.values())

    def is_slot_in_use(self, slot: str) -> bool:
        with self._lock:
            return any(st.connection.slot == slot for st in self._connections.values())

    def register_connection(self, state: RelayConnectionState) -> None:
        """Register a new connection, refusing duplicates (H2) and persisting records (M9)."""
        if not isinstance(state, RelayConnectionState):
            raise TypeError("state must be a RelayConnectionState")
        if state.connection.connector != "relay":
            raise ValueError("relay connections must have connector='relay'")
        with self._lock:
            if state.connection.name in self._connections or any(
                existing.connection.slot == state.connection.slot
                for existing in self._connections.values()
            ):
                raise ValueError("connection already exists")
            self._connections[state.connection.name] = state
            try:
                self._persist_locked()
            except Exception:
                self._connections.pop(state.connection.name, None)
                raise

    def remove_connection(self, name: str) -> RelayConnectionState | None:
        with self._lock:
            removed = self._connections.pop(name, None)
            if removed is not None:
                self._persist_locked()
            return removed

    def get_connection(self, name: str) -> RelayConnectionState | None:
        with self._lock:
            return self._connections.get(name)

    def offered_operations(self) -> dict[str, RelayToolRecord]:
        with self._lock:
            states = list(self._connections.values())
        merged: dict[str, RelayToolRecord] = {}
        for st in states:
            # M9: A record whose slot is empty offers nothing.
            if not self._slot_ready(st.connection):
                continue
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
        auth: str = "oauth",
    ) -> Any:
        """Run `action(client)`, coordinating per-slot single-flight refresh (M8)."""
        if auth != "oauth":
            return action(self.make_client(slot, mcp_url, owner=owner, auth=auth))
        refreshed = self._oauth.refresh_if_expired(
            slot,
            expected_resource=mcp_url,
            owner=owner,
        )

        last_used: list[str | None] = [None]
        client = self.make_client(
            slot,
            mcp_url,
            owner=owner,
            on_credential_read=lambda v: last_used.__setitem__(0, v),
        )
        try:
            return action(client)
        except AuthRequiredError:
            if refreshed:
                raise
            self._oauth.refresh(
                slot,
                expected_resource=mcp_url,
                owner=owner,
                failed_access=last_used[0],
            )
            retry_client = self.make_client(slot, mcp_url, owner=owner)
            return action(retry_client)

    def relist_connection(self, name: str) -> list[ChangeNote]:
        """Re-list tools; on any failure, hold every tool until a relist succeeds (M5)."""
        state = self.get_connection(name)
        if state is None:
            raise KeyError("unknown connection")
        try:
            tools = self.call_with_single_refresh(
                state.connection.slot,
                state.vendor.mcp_url,
                lambda client: client.list_tools(),
                owner=state.connection.owner,
                auth=state.auth,
            )
            with self._lock:
                current = self._connections.get(name)
                if current is None:
                    raise KeyError("unknown connection")
                notes = current.catalog.relist(tools)
                self._persist_locked()
                return notes
        except KeyError:
            raise
        except Exception:
            with self._lock:
                current = self._connections.get(name)
                if current is not None:
                    current.catalog.mark_relist_failed()
                    self._persist_locked()
            raise

    def set_allow(self, name: str, allow: str) -> RelayConnectionState:
        with self._lock:
            state = self._connections.get(name)
            if state is None:
                raise KeyError("unknown connection")
            before = state.catalog.allow
            state.catalog.set_allow(allow)
            try:
                self._persist_locked()
            except Exception:
                state.catalog.set_allow(before)
                raise
            return state

    def approve_tool_change(self, name: str, tool: str) -> RelayToolRecord:
        with self._lock:
            state = self._connections.get(name)
            if state is None:
                raise KeyError("unknown connection")
            rec = state.catalog.approve_change(tool)
            self._persist_locked()
            return rec

    def describe(self) -> dict[str, Any]:
        """Return connection descriptions in the broker shape; never reads credentials."""
        with self._lock:
            items = sorted(self._connections.items())

        connections_out: list[dict[str, Any]] = []
        for _, state in items:
            slot_set = self._slot_ready(state.connection)
            with self._lock:
                # M9: A record whose slot is empty offers nothing.
                ops = (
                    [rec.mcp_schema() for rec in state.catalog.offered_records()]
                    if slot_set
                    else []
                )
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
                    "allow": state.catalog.allow,
                    "auth": state.auth,
                }
            )
        return {"connections": connections_out}

    def control(
        self,
        action: str,
        person: str | None,
        params: dict[str, Any],
    ) -> BrokerReply:
        """Handle one front-verified control action. Never raises or returns secrets."""
        try:
            from .connect import ConnectError, VendorNotFoundError, slot_for_connection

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

            # M4: `person=None` is refused for every action except `client_metadata`.
            if person is None:
                return BrokerReply.denied()

            with self._lock:
                controller = self._controller
            if controller is None:
                return BrokerReply.unavailable(reason="broker_fault")

            if action == "begin_connect":
                if set(params) - {
                    "target",
                    "vendor_or_url",
                    "vendor",
                    "name",
                    "private",
                    "admin",
                    "any_url",
                    "allow",
                    "client",
                }:
                    return BrokerReply.invalid()
                any_url = params.get("any_url", False)
                allow = params.get("allow", "read")
                if not isinstance(any_url, bool) or allow not in ("read", "all"):
                    return BrokerReply.invalid()
                own_client = _own_client_from(params.get("client"))
                if own_client is False:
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
                if "admin" in params and not isinstance(params["admin"], bool):
                    return BrokerReply.invalid()
                is_admin = params.get("admin") is True
                # Ruling 2: Shared connections require `params.get("admin") is True`
                # and a name passing `valid_shared_name`.
                if not private and not is_admin:
                    return BrokerReply.denied()

                try:
                    start = controller.begin_connect(
                        person,
                        target,
                        name=name,
                        private=private,
                        admin=is_admin,
                        any_url=any_url,
                        allow=allow,
                        own_client=own_client,
                    )
                except Denied:
                    return BrokerReply.denied()
                except (VendorNotFoundError, AddressError, ValueError, TypeError):
                    return BrokerReply.invalid()
                except ConnectError:
                    return BrokerReply.denied()
                except OAuthError as exc:
                    if exc.reason in ("connection_pending", "too_many_pending_for_person"):
                        return BrokerReply.denied()
                    return BrokerReply.unavailable()
                except (McpError, Unavailable):
                    return BrokerReply.unavailable()
                finally:
                    own_client = None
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

            if action == "connect_direct":
                if set(params) - {"target", "name", "private", "admin", "allow", "auth"}:
                    return BrokerReply.invalid()
                target = params.get("target")
                name = params.get("name")
                private = params.get("private", False)
                admin_val = params.get("admin", False)
                allow = params.get("allow", "read")
                auth_obj = params.get("auth")
                if (
                    not isinstance(target, str)
                    or not target.strip()
                    or not valid_connection_name(name)
                    or not isinstance(private, bool)
                    or not isinstance(admin_val, bool)
                    or allow not in ("read", "all")
                    or not isinstance(auth_obj, dict)
                ):
                    return BrokerReply.invalid()
                kind = auth_obj.get("type")
                if kind == "headers":
                    if set(auth_obj) != {"type", "headers"}:
                        return BrokerReply.invalid()
                    headers = auth_obj.get("headers")
                elif kind == "none":
                    if set(auth_obj) != {"type"}:
                        return BrokerReply.invalid()
                    headers = None
                else:
                    return BrokerReply.invalid()
                if not private and not admin_val:
                    return BrokerReply.denied()
                try:
                    conn_state = controller.connect_direct(
                        person,
                        target,
                        name=name,
                        private=private,
                        admin=admin_val,
                        auth=kind,
                        headers=headers,
                        allow=allow,
                    )
                except Denied:
                    return BrokerReply.denied()
                except (VendorNotFoundError, AddressError, ValueError, TypeError):
                    return BrokerReply.invalid()
                except (ConnectError, AuthRequiredError):
                    return BrokerReply.denied()
                except (McpError, OAuthError, Unavailable):
                    return BrokerReply.unavailable()
                finally:
                    headers = None
                    auth_obj = None
                return BrokerReply(ok=True, result=_connection_result(conn_state))

            if action == "set_allow":
                if set(params) - {"name", "allow", "admin"}:
                    return BrokerReply.invalid()
                name = params.get("name")
                allow = params.get("allow")
                if "admin" in params and not isinstance(params["admin"], bool):
                    return BrokerReply.invalid()
                if not valid_connection_name(name) or allow not in ("read", "all"):
                    return BrokerReply.invalid()
                assert isinstance(name, str)
                conn_state = self.get_connection(name)
                if conn_state is None:
                    return BrokerReply.denied()
                if conn_state.connection.owner is not None:
                    if person != conn_state.connection.owner:
                        return BrokerReply.denied()
                elif params.get("admin") is not True:
                    return BrokerReply.denied()
                try:
                    conn_state = controller.set_allow(name, allow)
                except KeyError:
                    return BrokerReply.denied()
                return BrokerReply(ok=True, result=_connection_result(conn_state))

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
                        "callback_issuer_missing",
                    ):
                        return BrokerReply.denied()
                    if exc.reason in ("invalid_state", "invalid_code"):
                        return BrokerReply.invalid()
                    return BrokerReply.unavailable()
                except (AddressError, ValueError, TypeError):
                    return BrokerReply.invalid()
                except (McpError, Unavailable):
                    return BrokerReply.unavailable()
                return BrokerReply(ok=True, result=_connection_result(conn_state))

            if "admin" in params and not isinstance(params["admin"], bool):
                return BrokerReply.invalid()
            is_admin = params.get("admin") is True

            if action == "relist":
                if not (set(params) - {"admin"}) or set(params) - {
                    "name",
                    "connection",
                    "admin",
                }:
                    return BrokerReply.invalid()
                name = params.get("name", params.get("connection"))
                if not valid_connection_name(name):
                    return BrokerReply.invalid()
                assert isinstance(name, str)
                conn_state = self.get_connection(name)
                if conn_state is None:
                    return BrokerReply.denied()
                if conn_state.connection.owner is not None:
                    if person != conn_state.connection.owner:
                        return BrokerReply.denied()
                elif not is_admin:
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
                if (
                    set(params) - {"name", "connection", "tool", "admin"}
                    or "tool" not in params
                ):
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
                if conn_state.connection.owner is not None:
                    if person != conn_state.connection.owner:
                        return BrokerReply.denied()
                elif not is_admin:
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
            if not (set(params) - {"admin"}) or set(params) - {
                "name",
                "connection",
                "admin",
            }:
                return BrokerReply.invalid()
            name = params.get("name", params.get("connection"))
            if not valid_connection_name(name):
                return BrokerReply.invalid()
            assert isinstance(name, str)
            conn_state = self.get_connection(name)
            if conn_state is not None:
                if conn_state.connection.owner is not None:
                    if person != conn_state.connection.owner:
                        return BrokerReply.denied()
                elif not is_admin:
                    return BrokerReply.denied()
            else:
                # M9: Allow removing an orphan safe slot with no live connection record,
                # enforcing the exact same owner / shared-admin authorization rule.
                orphan_slot = slot_for_connection(name)
                slot_info = self._safe.describe(orphan_slot)
                if not slot_info.is_set:
                    return BrokerReply.denied()
                if is_private_id(name) or slot_info.owner is not None:
                    if not belongs_to(name, person) or slot_info.owner != person:
                        return BrokerReply.denied()
                elif not is_admin:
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
                conn = state.connection
                slot = conn.slot
                owner = conn.owner
                mcp_url = state.vendor.mcp_url
                auth = state.auth

            # M9 / F-07: Empty or owner-mismatched slot offers nothing and is denied.
            if not self._slot_ready(conn):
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
                    auth=auth,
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
