"""Transport-independent July 2026 MCP gateway core.

Inferred · Core builder (T1), 14 Dec 2026 (spec/sydney.md sections 3, 4 and 8).
- Speaks the stateless July 2026 MCP profile (`2026-07-28`): `server/discover`,
  `tools/list`, `tools/call` and `ping`.
- Never reads caller identity from JSON or `_meta`; `identity` is supplied by the
  transport (kernel peer UID on Unix sockets, verified authorizer claims on AWS
  Lambda) and resolved through `ControlStore.resolve`.
- Rejects identity-selecting argument or `_meta` keys at any nesting depth (P-03).
- Forbids effect operations in the catalog and at dispatch (P-11).
- Validates July 2026 HTTP mirrored headers (`MCP-Protocol-Version`, `Mcp-Method`,
  `Mcp-Name`, Base64 sentinels decoded once, duplicate singleton headers rejected)
  whenever `headers` is supplied.
- Enforces the admit -> check -> broker -> release sequence with content-free
  masked receipts (P-14, P-21, P-24).
"""

from __future__ import annotations

import base64
import binascii
import copy
import json
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Protocol

from connectors.base import (
    Denied,
    Grant,
    Invalid,
    Operation,
    Unavailable,
    check_arguments,
    granted_operation,
)
from trial.gateway import (
    CACHE,
    CAPABILITIES,
    MAX_LINE,
    VERSION,
    VERSION_KEY,
    content,
    failure,
    finite_only,
    unique_fields,
)
from trial.gateway import Invalid as WireInvalid

from .command import (
    MAX_COMMAND_CHARS,
    TFW_TOOL_NAME,
    CommandError,
    DiscoveryResult,
    ParsedToolCall,
    apply_output_shaping,
    parse_command,
    safe_parse_error_data,
    safe_schema_error_data,
    unavailable_error_data,
)
from .control import (
    AdmittedOp,
    ControlStore,
    GateSnapshot,
    SocketIdentity,
    args_digest,
    sanitize_method,
)

DEFAULT_SERVER_INFO: dict[str, str] = {"name": "tfw-gateway", "version": "0.1.0"}
PROFILE_META_KEY = "io.modelcontextprotocol/profile"
COMPACT_PROFILE = "compact"
SAFE_UNAVAILABLE_MESSAGES: frozenset[str] = frozenset(
    {
        "Linear needs reconnecting",
        "X rate limited",
        "X spending paused",
        "GitHub rate limited",
        "Reply too large",
        "Unavailable",
    }
)

# P-03: Model-controlled arguments must never select an owner, user, principal or authority.
FORBIDDEN_ARG_KEYS: frozenset[str] = frozenset(
    {
        "owner",
        "owner_id",
        "ownerid",
        "owner_name",
        "user",
        "user_id",
        "userid",
        "username",
        "user_name",
        "uid",
        "euid",
        "gid",
        "principal",
        "principal_id",
        "principalid",
        "actor",
        "actor_id",
        "actorid",
        "caller",
        "caller_id",
        "callerid",
        "account",
        "account_id",
        "accountid",
        "agent",
        "agent_id",
        "agentid",
        "grant",
        "grants",
        "slot",
        "endpoint",
        "workspace",
        "workspace_id",
        "workspaceid",
        "organization",
        "organization_id",
        "org_id",
        "token",
        "credential",
        "api_key",
        "secret",
        "as_user",
        "on_behalf_of",
        "impersonate",
    }
)

SINGLETON_HEADERS: frozenset[str] = frozenset(
    {
        "mcp-protocol-version",
        "mcp-method",
        "mcp-name",
        "authorization",
        "content-type",
    }
)

_B64_PREFIX = "=?base64?"
_B64_SUFFIX = "?="

BrokerCallable = Callable[[str, str, dict[str, Any], Grant], dict[str, Any]]


class HeaderMismatchError(Exception):
    """Raised when mirrored July 2026 HTTP headers are missing, duplicated or mismatched."""


class _RecordedInvalid(Invalid):
    """Internal marker indicating an invalid-params receipt was already committed."""

    def __init__(self, data: dict[str, Any] | None = None) -> None:
        super().__init__()
        self.data = data


class CatalogEntryProtocol(Protocol):
    @property
    def provider(self) -> str: ...

    @property
    def operation(self) -> Operation: ...

    def mcp_schema(self) -> dict[str, Any]: ...


class CatalogProtocol(Protocol):
    @property
    def operations(self) -> Mapping[str, CatalogEntryProtocol]: ...

    def entry(self, name: str) -> CatalogEntryProtocol | None: ...

    def operation_names(self) -> frozenset[str]: ...


@dataclass(frozen=True)
class StaticCatalogEntry:
    """Single reviewed, read-only operation entry for `StaticCatalog`."""

    provider: str
    operation: Operation

    def mcp_schema(self) -> dict[str, Any]:
        schema = copy.deepcopy(self.operation.input_schema)
        schema.setdefault("type", "object")
        schema["additionalProperties"] = False
        return {
            "name": self.operation.name,
            "description": self.operation.description,
            "inputSchema": schema,
        }


class StaticCatalog:
    """Provider-agnostic read-only operation catalog enforcing P-11 (zero effect ops)."""

    def __init__(self, entries: Mapping[str, StaticCatalogEntry]) -> None:
        validated: dict[str, StaticCatalogEntry] = {}
        for name, entry in entries.items():
            if not isinstance(entry.provider, str) or not entry.provider:
                raise ValueError(f"Invalid provider in catalog: {entry.provider!r}")
            if not isinstance(entry.operation, Operation):
                raise TypeError(f"Invalid operation entry for {name!r}")
            if entry.operation.name != name:
                raise ValueError(f"Mismatched operation name: {name!r}")
            if entry.operation.effect:
                raise ValueError(f"Effect operations are forbidden in catalog: {name!r}")
            validated[name] = entry
        self._entries = validated

    @property
    def operations(self) -> dict[str, StaticCatalogEntry]:
        return dict(self._entries)

    def entry(self, name: str) -> StaticCatalogEntry | None:
        return self._entries.get(name)

    def operation_names(self) -> frozenset[str]:
        return frozenset(self._entries)


def has_forbidden_key(obj: Any) -> bool:
    """Return True if `obj` contains any P-03 identity/authority key at any depth."""
    if isinstance(obj, dict):
        for key, value in obj.items():
            if isinstance(key, str) and key.strip().lower() in FORBIDDEN_ARG_KEYS:
                return True
            if has_forbidden_key(value):
                return True
    elif isinstance(obj, list):
        for item in obj:
            if has_forbidden_key(item):
                return True
    return False


def decode_header_value(raw: str) -> str:
    """Decode one July 2026 MCP Base64 header sentinel (`=?base64?...?=`) at most once.

    Raises `HeaderMismatchError` on malformed Base64 or invalid UTF-8.
    """
    value = raw.strip(" \t")
    if value.startswith(_B64_PREFIX) and value.endswith(_B64_SUFFIX):
        inner = value[len(_B64_PREFIX) : -len(_B64_SUFFIX)]
        try:
            decoded = base64.b64decode(inner.encode("ascii"), validate=True)
            return decoded.decode("utf-8")
        except (UnicodeEncodeError, UnicodeDecodeError, binascii.Error, ValueError):
            raise HeaderMismatchError() from None
    return value


def _normalize_singleton_headers(
    headers: Mapping[str, str | Sequence[str]],
) -> dict[str, str]:
    """Extract case-folded singleton headers, rejecting any duplicate occurrence."""
    normalized: dict[str, str] = {}
    for raw_key, raw_val in headers.items():
        if not isinstance(raw_key, str):
            raise HeaderMismatchError()
        key = raw_key.lower()
        if key not in SINGLETON_HEADERS:
            continue
        if key in normalized:
            raise HeaderMismatchError()
        if isinstance(raw_val, str):
            normalized[key] = raw_val
        elif isinstance(raw_val, Sequence):
            if len(raw_val) != 1 or not isinstance(raw_val[0], str):
                raise HeaderMismatchError()
            normalized[key] = raw_val[0]
        else:
            raise HeaderMismatchError()
    return normalized


def _validate_headers(
    headers: Mapping[str, str | Sequence[str]],
    *,
    method: str,
    version: str,
    params: dict[str, Any],
    require_headers: bool,
) -> None:
    """Verify July 2026 HTTP mirrored headers against the parsed JSON-RPC body."""
    seen = _normalize_singleton_headers(headers)

    hdr_version = seen.get("mcp-protocol-version")
    if hdr_version is None:
        if require_headers:
            raise HeaderMismatchError()
    elif hdr_version.strip(" \t") != version:
        raise HeaderMismatchError()

    hdr_method = seen.get("mcp-method")
    if hdr_method is None:
        if require_headers:
            raise HeaderMismatchError()
    elif hdr_method.strip(" \t") != method:
        raise HeaderMismatchError()

    hdr_name = seen.get("mcp-name")
    if method == "tools/call":
        body_name = params.get("name")
        if hdr_name is None:
            if require_headers:
                raise HeaderMismatchError()
        else:
            decoded_name = decode_header_value(hdr_name)
            if not isinstance(body_name, str) or decoded_name != body_name:
                raise HeaderMismatchError()
    elif hdr_name is not None:
        raise HeaderMismatchError()


def tfw_tool_schema() -> dict[str, Any]:
    """Single-tool MCP schema for compact-profile clients (`name="tfw"`, `command` string)."""
    return {
        "name": TFW_TOOL_NAME,
        "description": (
            "Run a Acme gateway command (`tools`, `<provider>`, "
            "`search <words>`, `<provider> <resource> <verb> [arg] [--flag val]`, "
            "`<...> --help`, `call <tool> --json '{...}'`, `--fields a,b`, `--max-chars N`)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "command": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": MAX_COMMAND_CHARS,
                },
            },
            "required": ["command"],
            "additionalProperties": False,
        },
    }


def _is_compact_profile(meta: Mapping[str, Any]) -> bool:
    if meta.get(PROFILE_META_KEY) == COMPACT_PROFILE:
        return True
    caps = meta.get(CAPABILITIES)
    if isinstance(caps, Mapping):
        tfw_caps = caps.get(TFW_TOOL_NAME)
        if isinstance(tfw_caps, Mapping) and tfw_caps.get("profile") == COMPACT_PROFILE:
            return True
    return False


def _compact_content(
    projection: dict[str, Any], *, text_override: str | None = None
) -> dict[str, Any]:
    text = (
        text_override
        if text_override is not None
        else json.dumps(projection, separators=(",", ":"))
    )
    return {
        "content": [{"type": "text", "text": text}],
        "structuredContent": projection,
        "isError": False,
    }


def _unmapped_rate_key(identity: Any) -> str:
    if isinstance(identity, SocketIdentity):
        return f"unmapped:{identity.peer_uid}"
    if type(identity) is int:
        return f"unmapped:{identity}"
    if hasattr(identity, "peer_uid"):
        return f"unmapped:{identity.peer_uid}"
    if isinstance(identity, str) and identity:
        return f"unmapped:{identity}"
    return "unmapped:unknown"


class Gateway:
    """Transport-independent July 2026 MCP gateway core."""

    def __init__(
        self,
        *,
        control: ControlStore,
        catalog: CatalogProtocol,
        broker: BrokerCallable,
        server_info: Mapping[str, str] | None = None,
        safe_unavailable_messages: frozenset[str] = SAFE_UNAVAILABLE_MESSAGES,
        require_headers: bool = True,
        unmapped_reason: str = "unmapped_uid",
    ) -> None:
        if not callable(broker):
            raise TypeError("broker must be callable")
        # P-11: fail closed if the catalog carries any effect operation.
        for name, entry in catalog.operations.items():
            if entry.operation.effect:
                raise ValueError(f"Effect operations are forbidden in gateway catalog: {name!r}")
        if unmapped_reason not in ("unmapped_uid", "unmapped_identity"):
            raise ValueError(f"Unsupported unmapped_reason: {unmapped_reason!r}")
        self.control = control
        self.catalog = catalog
        self.broker = broker
        self.server_info = dict(server_info or DEFAULT_SERVER_INFO)
        self.safe_unavailable_messages = safe_unavailable_messages
        self.require_headers = require_headers
        self._unmapped_reason = unmapped_reason

    def _tools_for_principal(self, principal: str) -> list[dict[str, Any]]:
        entries = self.catalog.operations
        grants: dict[str, Grant] = {}
        for provider in sorted({entry.provider for entry in entries.values()}):
            grant_info = self.control.grant(principal, provider)
            if grant_info is not None:
                grants[provider] = grant_info[0]
        # List only what the caller can call: a granted provider, and the
        # operation's own resource requirement if it has one (R6).
        return [
            entry.mcp_schema()
            for _, entry in sorted(entries.items())
            if not entry.operation.effect
            and entry.provider in grants
            and granted_operation(entry.operation, grants[entry.provider])
        ]

    def handle(
        self,
        identity: Any,
        body: bytes | str,
        headers: Mapping[str, str | Sequence[str]] | None = None,
        *,
        checkpoint: Callable[[str], None] = lambda _: None,
    ) -> dict[str, Any] | None:
        """Handle one July 2026 MCP JSON-RPC request for a transport-verified `identity`.

        Returns a JSON-RPC 2.0 response dict, or `None` for accepted notifications.
        `identity` comes strictly from the transport, never from `body` or `_meta`.
        """
        rpc_id: Any = None
        safe_method = "other"
        resolved: tuple[str, str] | None = None

        try:
            if isinstance(body, str):
                raw_bytes = body.encode("utf-8")
            elif isinstance(body, (bytes, bytearray)):
                raw_bytes = bytes(body)
            else:
                raise WireInvalid()

            if len(raw_bytes) > MAX_LINE:
                raise WireInvalid()

            obj = json.loads(
                raw_bytes,
                object_pairs_hook=unique_fields,
                parse_constant=finite_only,
            )
            if not isinstance(obj, dict) or obj.get("jsonrpc") != "2.0":
                return failure(None, -32600, "Invalid request")

            method = obj.get("method")
            safe_method = sanitize_method(method)
            resolved = self.control.resolve(identity)

            if "id" not in obj and isinstance(method, str) and method.startswith("notifications/"):
                if resolved is None:
                    self.control.receipt(
                        principal="unmapped",
                        binding=None,
                        method="other",
                        provider=None,
                        operation=None,
                        outcome="denied",
                        reason=self._unmapped_reason,
                    )
                return None

            if (
                not isinstance(method, str)
                or type(obj.get("id")) not in (str, int)
                or set(obj) - {"jsonrpc", "id", "method", "params"}
            ):
                return failure(None, -32600, "Invalid request")
            rpc_id = obj["id"]
            if isinstance(rpc_id, int) and abs(rpc_id) > 2**53 - 1:
                return failure(None, -32600, "Invalid request")

            rate_key = resolved[0] if resolved is not None else _unmapped_rate_key(identity)
            if not self.control.allow_rate(rate_key):
                return failure(rpc_id, -32029, "Rate limit exceeded")

            # P-02: Unmapped caller gets zero catalog, zero server metadata and one masked receipt.
            if resolved is None:
                self.control.receipt(
                    principal="unmapped",
                    binding=None,
                    method=safe_method,
                    provider=None,
                    operation=None,
                    outcome="denied",
                    reason=self._unmapped_reason,
                )
                return failure(rpc_id, -32602, "Unavailable operation", unavailable_error_data())

            principal, binding = resolved

            params = obj.get("params")
            meta = params.get("_meta") if isinstance(params, dict) else None
            if (
                not isinstance(meta, dict)
                or not isinstance(meta.get(VERSION_KEY), str)
                or not isinstance(meta.get(CAPABILITIES), dict)
            ):
                raise WireInvalid()

            if has_forbidden_key(meta):
                self.control.receipt(
                    principal=principal,
                    binding=binding,
                    method=safe_method,
                    provider=None,
                    operation=None,
                    outcome="denied",
                    reason="forbidden_argument",
                )
                return failure(rpc_id, -32602, "Invalid params")

            if headers is not None:
                try:
                    _validate_headers(
                        headers,
                        method=method,
                        version=meta[VERSION_KEY],
                        params=params,
                        require_headers=self.require_headers,
                    )
                except HeaderMismatchError:
                    self.control.receipt(
                        principal=principal,
                        binding=binding,
                        method=safe_method,
                        provider=None,
                        operation=None,
                        outcome="denied",
                        reason="header_mismatch",
                    )
                    return failure(rpc_id, -32020, "Invalid mirrored header")

            if meta[VERSION_KEY] != VERSION:
                self.control.receipt(
                    principal=principal,
                    binding=binding,
                    method=safe_method,
                    provider=None,
                    operation=None,
                    outcome="denied",
                    reason="unsupported_version",
                )
                return failure(
                    rpc_id,
                    -32022,
                    "Unsupported protocol version",
                    {"supported": [VERSION], "requested": meta[VERSION_KEY]},
                )

            if method != "tools/call" and set(params) != {"_meta"}:
                raise WireInvalid()

            # Verify gates on every request before returning any catalog or executing.
            try:
                gen = self.control.gates(principal, binding)
            except Denied:
                self.control.receipt(
                    principal=principal,
                    binding=binding,
                    method=safe_method,
                    provider=None,
                    operation=None,
                    outcome="denied",
                    reason="stopped",
                )
                return failure(rpc_id, -32602, "Unavailable operation", unavailable_error_data())

            if method == "tools/call":
                result = self._handle_tool_call(principal, binding, gen, params, checkpoint)
            elif method == "tools/list":
                tools = self._tools_for_principal(principal)
                if _is_compact_profile(meta):
                    tools = [tfw_tool_schema()] if tools else []
                self.control.receipt(
                    principal=principal,
                    binding=binding,
                    method="tools/list",
                    provider=None,
                    operation=None,
                    outcome="allowed",
                    reason=None,
                )
                result = {**CACHE, "tools": tools}
            elif method == "server/discover":
                self.control.receipt(
                    principal=principal,
                    binding=binding,
                    method="server/discover",
                    provider=None,
                    operation=None,
                    outcome="allowed",
                    reason=None,
                )
                result = {
                    **CACHE,
                    "supportedVersions": [VERSION],
                    "capabilities": {"tools": {}},
                    "_meta": {"io.modelcontextprotocol/serverInfo": self.server_info},
                }
            elif method == "ping":
                # ping writes no receipt and commits no transaction.
                result = {}
            else:
                self.control.receipt(
                    principal=principal,
                    binding=binding,
                    method="other",
                    provider=None,
                    operation=None,
                    outcome="denied",
                    reason="method_not_found",
                )
                return failure(rpc_id, -32601, "Method not found")

            return {"jsonrpc": "2.0", "id": rpc_id, "result": {"resultType": "complete", **result}}
        except (json.JSONDecodeError, UnicodeError, RecursionError, ValueError):
            return failure(None, -32700, "Parse error")
        except _RecordedInvalid as exc:
            return failure(rpc_id, -32602, "Invalid params", exc.data)
        except (WireInvalid, Invalid):
            if resolved is not None:
                self.control.receipt(
                    principal=resolved[0],
                    binding=resolved[1],
                    method=safe_method,
                    provider=None,
                    operation=None,
                    outcome="invalid",
                    reason="invalid_params",
                )
            return failure(rpc_id, -32602, "Invalid params")
        except Denied:
            return failure(rpc_id, -32602, "Unavailable operation", unavailable_error_data())
        except (Unavailable, OSError) as exc:
            msg = str(exc).strip() if isinstance(exc, Unavailable) else "Unavailable"
            if msg not in self.safe_unavailable_messages:
                msg = "Unavailable"
            return failure(rpc_id, -32603, msg)

    def _handle_tool_call(
        self,
        principal: str,
        binding: str,
        gen: GateSnapshot,
        params: dict[str, Any],
        checkpoint: Callable[[str], None],
    ) -> dict[str, Any]:
        if set(params) - {"_meta", "name", "arguments"}:
            raise Invalid()
        name = params.get("name")
        arguments = params.get("arguments", {})
        if not isinstance(name, str) or not isinstance(arguments, dict):
            raise Invalid()

        # P-03: Reject any argument naming an owner, user, principal or authority field.
        if has_forbidden_key(arguments):
            self.control.receipt(
                principal=principal,
                binding=binding,
                method="tools/call",
                provider=None,
                operation=None,
                outcome="denied",
                reason="forbidden_argument",
            )
            raise _RecordedInvalid()

        if name == TFW_TOOL_NAME:
            return self._handle_tfw_call(principal, binding, gen, arguments, checkpoint)

        projection = self._execute_operation(principal, binding, gen, name, arguments, checkpoint)
        return content(**projection)

    def _handle_tfw_call(
        self,
        principal: str,
        binding: str,
        gen: GateSnapshot,
        arguments: dict[str, Any],
        checkpoint: Callable[[str], None],
    ) -> dict[str, Any]:
        if set(arguments) != {"command"} or not isinstance(arguments.get("command"), str):
            self.control.receipt(
                principal=principal,
                binding=binding,
                method="tools/call",
                provider=None,
                operation=None,
                outcome="invalid",
                reason="invalid_params",
            )
            raise _RecordedInvalid(
                {
                    "code": "invalid_command",
                    "fields": ["command"],
                    "required": ["command"],
                    "hint": "Required field: command.",
                }
            )

        caller_tools = self._tools_for_principal(principal)
        try:
            parsed = parse_command(arguments["command"], caller_tools)
        except CommandError as exc:
            if exc.kind == "denied":
                self.control.receipt(
                    principal=principal,
                    binding=binding,
                    method="tools/call",
                    provider=None,
                    operation=None,
                    outcome="denied",
                    reason="unknown_operation",
                )
                raise Denied() from None
            resolved_provider: str | None = None
            resolved_operation: str | None = None
            if exc.tool_name:
                matched_entry = self.catalog.entry(exc.tool_name)
                if (
                    matched_entry is not None
                    and not matched_entry.operation.effect
                    and self.control.grant(principal, matched_entry.provider) is not None
                ):
                    resolved_provider = matched_entry.provider
                    resolved_operation = exc.tool_name
            self.control.receipt(
                principal=principal,
                binding=binding,
                method="tools/call",
                provider=resolved_provider,
                operation=resolved_operation,
                outcome="invalid",
                reason="invalid_params",
            )
            raise _RecordedInvalid(safe_parse_error_data(exc)) from None

        if isinstance(parsed, DiscoveryResult):
            self.control.receipt(
                principal=principal,
                binding=binding,
                method="tools/call",
                provider=None,
                operation=None,
                outcome="allowed",
                reason=None,
            )
            return _compact_content(parsed.to_projection(), text_override=parsed.text)

        assert isinstance(parsed, ParsedToolCall)
        if has_forbidden_key(parsed.arguments):
            forbid_provider: str | None = None
            forbid_op: str | None = None
            forbid_entry = self.catalog.entry(parsed.tool_name)
            if (
                forbid_entry is not None
                and not forbid_entry.operation.effect
                and self.control.grant(principal, forbid_entry.provider) is not None
            ):
                forbid_provider = forbid_entry.provider
                forbid_op = parsed.tool_name
            self.control.receipt(
                principal=principal,
                binding=binding,
                method="tools/call",
                provider=forbid_provider,
                operation=forbid_op,
                outcome="denied",
                reason="forbidden_argument",
            )
            raise _RecordedInvalid()

        projection = self._execute_operation(
            principal,
            binding,
            gen,
            parsed.tool_name,
            parsed.arguments,
            checkpoint,
        )
        shaped = apply_output_shaping(
            projection,
            fields=parsed.fields,
            max_chars=parsed.max_chars,
        )
        return _compact_content(shaped)

    def _execute_operation(
        self,
        principal: str,
        binding: str,
        gen: GateSnapshot,
        name: str,
        arguments: dict[str, Any],
        checkpoint: Callable[[str], None],
    ) -> dict[str, Any]:
        entry = self.catalog.entry(name)
        if entry is None or entry.operation.effect:
            self.control.receipt(
                principal=principal,
                binding=binding,
                method="tools/call",
                provider=None,
                operation=None,
                outcome="denied",
                reason="unknown_operation",
            )
            raise Denied()

        grant_info = self.control.grant(principal, entry.provider)
        if grant_info is None:
            self.control.receipt(
                principal=principal,
                binding=binding,
                method="tools/call",
                provider=entry.provider,
                operation=name,
                outcome="denied",
                reason="no_grant",
            )
            raise Denied()
        grant, grant_version = grant_info
        if not granted_operation(entry.operation, grant):
            self.control.receipt(
                principal=principal,
                binding=binding,
                method="tools/call",
                provider=entry.provider,
                operation=name,
                outcome="denied",
                reason="no_grant",
            )
            raise Denied()

        try:
            check_arguments(entry.operation, arguments)
        except Invalid:
            self.control.receipt(
                principal=principal,
                binding=binding,
                method="tools/call",
                provider=entry.provider,
                operation=name,
                outcome="invalid",
                reason="invalid_params",
            )
            raise _RecordedInvalid(
                safe_schema_error_data(entry.operation.input_schema, code="invalid_argument")
            ) from None

        call_gen = gen.with_grant(entry.provider, grant_version, operation=name)
        op = AdmittedOp(
            provider=entry.provider,
            operation=name,
            grant_version=grant_version,
            args_digest=args_digest(arguments),
        )
        try:
            ref = self.control.admit(call_gen, op)
        except Denied:
            self.control.receipt(
                principal=principal,
                binding=binding,
                method="tools/call",
                provider=entry.provider,
                operation=name,
                outcome="denied",
                reason="stopped",
            )
            raise

        # Pre-broker check: verify gates and grant version still hold before dispatching.
        checkpoint("before_broker")
        abort_reason: str | None = None
        try:
            current_gen = self.control.gates(principal, binding)
            if current_gen.digest() != gen.digest():
                abort_reason = "stopped"
                raise Denied()
            current_grant = self.control.grant(principal, entry.provider)
            if current_grant is None or current_grant[1] != grant_version:
                abort_reason = "grant_revoked"
                raise Denied()
        except Denied:
            self.control.abort(ref, "denied", abort_reason or "stopped")
            raise

        try:
            projection = self.broker(principal, name, arguments, grant)
        except Denied:
            self.control.abort(ref, "denied", "broker_denied")
            raise
        except Invalid:
            self.control.abort(ref, "invalid", "invalid_params")
            raise _RecordedInvalid() from None
        except Unavailable as exc:
            abort_reason = getattr(exc, "receipt_reason", None)
            if abort_reason not in ("broker_fault", "reply_too_large"):
                abort_reason = "broker_unavailable"
            self.control.abort(ref, "unavailable", abort_reason)
            raise

        if not isinstance(projection, dict):
            self.control.abort(ref, "unavailable", "broker_unavailable")
            raise Unavailable("Unavailable")

        # Post-broker release: rechecks gates, grant version and pending state;
        # commits its own denial receipt before raising Denied.
        checkpoint("before_release")
        self.control.release(ref, call_gen)
        return projection
