"""Licit's MCP door: wraps `core.mcp.Gateway` without modifying `core/`.

Inferred · Builder C2, 16 Dec 2026.

Exposes one tool named `licit` by default (full typed list when requested via
`_meta["io.modelcontextprotocol/profile"] == "full"`), attaches connect-time
`instructions` on `server/discover`, answers `help` / `help <topic>` and
`connect <vendor-or-https-url> [--name NAME] [--private]` for authorized active
callers, treats calls naming `tfw` identically to unknown tools, and rewrites
gateway-generated `tfw` text to `licit`.
"""

from __future__ import annotations

import copy
import json
import re
import urllib.parse
from collections.abc import Callable, Mapping, Sequence
from typing import Any

from connectors.base import Denied
from core.command import (
    TFW_TOOL_NAME,
    CommandError,
    DiscoveryResult,
    encode_command_argv,
    parse_command,
    split_command,
)
from core.mcp import (
    MAX_LINE,
    PROFILE_META_KEY,
    HeaderMismatchError,
    decode_header_value,
    finite_only,
    tfw_tool_schema,
    unique_fields,
)

from . import howto, ports

LICIT_TOOL_NAME = "licit"
FULL_PROFILE = "full"

ConnectCallable = Callable[[str, str, str | None, bool], dict[str, Any]]

_TFW_GATEWAY_RE = re.compile(r"\btfw-gateway\b", re.IGNORECASE)
_TFW_WORD_RE = re.compile(r"\btfw\b", re.IGNORECASE)
_VENDOR_TARGET_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_BLOCKED_CANDIDATES: tuple[str, ...] = ("__x", "__y", "__z", "__licit_unknown__")

_CONNECT_HELP = (
    "Usage: licit connect <vendor-or-https-url> [--name NAME] [--private]\n"
    "\n"
    "Connect a vendor or remote HTTPS MCP server to this Licit.\n"
    "Options:\n"
    "  --name NAME   Connection name (lowercase letters and digits, e.g. notion)\n"
    "  --private     Make this a private connection (see `help private`)\n"
    "  -h, --help    Show this help\n"
)

_UNAVAILABLE_OP_DATA: dict[str, str] = {
    "code": "unavailable_operation",
    "hint": "Not available to you. Run `licit tools` to list your commands.",
}


def licit_tool_schema() -> dict[str, Any]:
    """Single-tool MCP schema for Licit (`name="licit"`, same inputSchema as `tfw`)."""
    schema = copy.deepcopy(tfw_tool_schema())
    schema["name"] = LICIT_TOOL_NAME
    schema["description"] = howto.TOOL_DESCRIPTION
    return schema


def _rewrite_tfw_str(text: str) -> str:
    replaced = _TFW_GATEWAY_RE.sub(LICIT_TOOL_NAME, text)
    return _TFW_WORD_RE.sub(LICIT_TOOL_NAME, replaced)


def _rewrite_tfw_obj(obj: Any) -> Any:
    if isinstance(obj, str):
        return _rewrite_tfw_str(obj)
    if isinstance(obj, list):
        return [_rewrite_tfw_obj(item) for item in obj]
    if isinstance(obj, dict):
        return {k: _rewrite_tfw_obj(v) for k, v in obj.items()}
    return obj


def _rpc_error(
    rpc_id: Any,
    code: int,
    message: str,
    data: dict[str, Any] | None = None,
) -> dict[str, Any]:
    err: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        err["data"] = dict(data)
    return {"jsonrpc": "2.0", "id": rpc_id, "error": err}


def _strip_prefix_shaping_tokens(tokens: Sequence[str]) -> list[str] | None:
    """Strip leading `--fields` / `--max-chars` flags; return None if malformed."""
    items = list(tokens)
    idx = 0
    while idx < len(items):
        tok = items[idx]
        if tok == "--fields" or tok.startswith("--fields="):
            if tok == "--fields":
                if idx + 1 >= len(items):
                    return None
                idx += 2
            else:
                idx += 1
            continue
        if tok == "--max-chars" or tok.startswith("--max-chars="):
            if tok == "--max-chars":
                if idx + 1 >= len(items):
                    return None
                idx += 2
            else:
                idx += 1
            continue
        break
    return items[idx:]


def _inspect_command(
    raw_command: str,
) -> tuple[str, str | None, str | None, list[str] | None]:
    """Normalize a leading `licit` token and detect built-in `help` or `connect` commands.

    Returns `(forwarded_command, builtin_kind, help_topic, connect_tail)`.
    `builtin_kind` is `"help"`, `"connect"`, or `None`.
    If tokenization fails, returns `(raw_command, None, None, None)` so
    `Gateway` reports the exact parse error.
    """
    try:
        tokens = split_command(raw_command)
    except CommandError:
        return raw_command, None, None, None

    if tokens and tokens[0] == LICIT_TOOL_NAME:
        trimmed = tokens[1:]
        try:
            forwarded = encode_command_argv(trimmed) if trimmed else ""
        except CommandError:
            forwarded = raw_command
        tokens = trimmed
    else:
        forwarded = raw_command

    rest = _strip_prefix_shaping_tokens(tokens)
    if rest is None or not rest:
        return forwarded, None, None, None

    head = rest[0]
    tail = rest[1:]
    if head == "help":
        if not tail or tail in (["-h"], ["--help"]):
            return forwarded, "help", None, None
        return forwarded, "help", " ".join(tail), None

    if head == "connect":
        return forwarded, "connect", None, tail

    return forwarded, None, None, None


def _valid_connect_target(target: str) -> bool:
    if not isinstance(target, str) or not target or any(ch in target for ch in "\r\n\x00 \t"):
        return False
    if "://" in target:
        parsed = urllib.parse.urlsplit(target)
        if parsed.scheme.lower() != "https" or not parsed.hostname:
            return False
        if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
            return False
        if parsed.fragment:
            return False
        try:
            _ = parsed.port
        except ValueError:
            return False
        return True
    return _VENDOR_TARGET_RE.fullmatch(target) is not None


def _parse_connect_tail(
    tail: Sequence[str],
) -> tuple[bool, str | None, str | None, bool, dict[str, Any] | None]:
    """Parse `connect` arguments.

    Returns `(is_help, target, name, private, error_data)`.
    """
    tokens = list(tail)
    for tok in tokens:
        if tok == "--":
            break
        if tok in ("-h", "--help"):
            return True, None, None, False, None

    target: str | None = None
    name: str | None = None
    private = False
    seen_name = False
    seen_private = False
    idx = 0
    while idx < len(tokens):
        tok = tokens[idx]
        if tok == "--private":
            if seen_private:
                return (
                    False,
                    None,
                    None,
                    False,
                    {
                        "code": "duplicate_argument",
                        "hint": "Pass `--private` at most once.",
                    },
                )
            private = True
            seen_private = True
            idx += 1
            continue
        if tok == "--name" or tok.startswith("--name="):
            if seen_name:
                return (
                    False,
                    None,
                    None,
                    False,
                    {
                        "code": "duplicate_argument",
                        "hint": "Pass `--name` at most once.",
                    },
                )
            if tok == "--name":
                if idx + 1 >= len(tokens):
                    return (
                        False,
                        None,
                        None,
                        False,
                        {
                            "code": "missing_argument",
                            "hint": "Option `--name` requires a value. Run `licit connect --help` for usage.",
                        },
                    )
                val = tokens[idx + 1]
                idx += 2
            else:
                val = tok.split("=", 1)[1]
                idx += 1
            if not ports.valid_connection_name(val):
                return (
                    False,
                    None,
                    None,
                    False,
                    {
                        "code": "invalid_argument",
                        "hint": "Invalid `--name`. Use lowercase letters and digits starting with a letter.",
                    },
                )
            name = val
            seen_name = True
            continue
        if tok.startswith("-"):
            return (
                False,
                None,
                None,
                False,
                {
                    "code": "unknown_option",
                    "hint": "Unknown option. Run `licit connect --help` for usage.",
                },
            )
        if target is not None:
            return (
                False,
                None,
                None,
                False,
                {
                    "code": "unexpected_positional",
                    "hint": "Pass one vendor name or https:// URL. Run `licit connect --help` for usage.",
                },
            )
        target = tok
        idx += 1

    if target is None:
        return (
            False,
            None,
            None,
            False,
            {
                "code": "missing_argument",
                "hint": "Missing target. Usage: `licit connect <vendor-or-https-url> [--name NAME] [--private]`.",
            },
        )
    if not _valid_connect_target(target):
        return (
            False,
            None,
            None,
            False,
            {
                "code": "invalid_argument",
                "hint": "Target must be a vendor name or an https:// URL.",
            },
        )
    return False, target, name, private, None


def _format_connect_text(result: Mapping[str, Any]) -> str:
    auth_url = result.get("authorize_url")
    if isinstance(auth_url, str) and auth_url.strip():
        return f"Ask the person to open this link and approve: {auth_url.strip()}"
    paste_url = result.get("paste_url")
    if isinstance(paste_url, str) and paste_url.strip():
        return f"Ask the person to open this link and enter their key: {paste_url.strip()}"
    msg = result.get("message")
    if isinstance(msg, str) and msg.strip():
        return msg.strip()
    return json.dumps(result, separators=(",", ":"))


def _rewrite_mcp_name_header(
    headers: Mapping[str, str | Sequence[str]] | None,
    *,
    expected_name: str,
    replacement_name: str,
) -> Mapping[str, str | Sequence[str]] | None:
    """Rewrite a single matching `Mcp-Name` header; preserve mismatches and duplicates."""
    if headers is None:
        return None

    name_keys = [k for k in headers if isinstance(k, str) and k.lower() == "mcp-name"]
    if len(name_keys) != 1:
        return headers

    key = name_keys[0]
    raw_val = headers[key]
    if isinstance(raw_val, str):
        candidate = raw_val
        was_seq = False
    elif isinstance(raw_val, Sequence) and len(raw_val) == 1 and isinstance(raw_val[0], str):
        candidate = raw_val[0]
        was_seq = True
    else:
        return headers

    try:
        decoded = decode_header_value(candidate)
    except HeaderMismatchError:
        return headers

    if decoded != expected_name:
        return headers

    rewritten: dict[str, str | Sequence[str]] = dict(headers)
    rewritten[key] = [replacement_name] if was_seq else replacement_name
    return rewritten


class LicitDoor:
    """Wraps an unchanged `core.mcp.Gateway` with Licit's single-tool door."""

    def __init__(
        self,
        gateway: Any,
        *,
        connect: ConnectCallable | None = None,
    ) -> None:
        if (
            not callable(getattr(gateway, "handle", None))
            or getattr(gateway, "control", None) is None
            or getattr(gateway, "catalog", None) is None
        ):
            raise TypeError("gateway must be a core.mcp.Gateway instance")
        if connect is not None and not callable(connect):
            raise TypeError("connect must be callable or None")
        self._gateway = gateway
        self._connect = connect

    def _blocked_tool_name(self) -> str:
        catalog = self._gateway.catalog
        for candidate in _BLOCKED_CANDIDATES:
            if catalog.entry(candidate) is None:
                return candidate
        return "__licit_blocked_tool__"

    def _is_discovery_command(self, identity: Any, command: str) -> bool:
        try:
            resolved = self._gateway.control.resolve(identity)
            if resolved is None:
                return False
            tools_fn = getattr(self._gateway, "_tools_for_principal", None)
            if not callable(tools_fn):
                return False
            parsed = parse_command(command, tools_fn(resolved[0]))
            return isinstance(parsed, DiscoveryResult)
        except (CommandError, Exception):  # noqa: BLE001 - fall back conservatively
            return False

    def _forward(
        self,
        identity: Any,
        body: bytes | str,
        headers: Mapping[str, str | Sequence[str]] | None,
        checkpoint: Callable[[str], None] | None,
    ) -> dict[str, Any] | None:
        if checkpoint is None:
            return self._gateway.handle(identity, body, headers=headers)
        return self._gateway.handle(identity, body, headers=headers, checkpoint=checkpoint)

    def _handle_connect(
        self,
        identity: Any,
        rpc_id: Any,
        tail: Sequence[str],
    ) -> dict[str, Any]:
        is_help, target, name, private, err_data = _parse_connect_tail(tail)
        if is_help:
            return {
                "jsonrpc": "2.0",
                "id": rpc_id,
                "result": {
                    "resultType": "complete",
                    "content": [{"type": "text", "text": _CONNECT_HELP}],
                    "structuredContent": {"help": _CONNECT_HELP},
                    "isError": False,
                },
            }
        if err_data is not None:
            return _rpc_error(rpc_id, -32602, "Invalid params", err_data)

        if self._connect is None:
            msg = "Connecting new tools is not set up on this Licit."
            payload = {"configured": False, "message": msg}
            return {
                "jsonrpc": "2.0",
                "id": rpc_id,
                "result": {
                    "resultType": "complete",
                    "content": [{"type": "text", "text": msg}],
                    "structuredContent": payload,
                    "isError": False,
                },
            }

        # Re-resolve person and active gates from the control store (never from the request).
        resolved = self._gateway.control.resolve(identity)
        if resolved is None:
            return _rpc_error(rpc_id, -32602, "Unavailable operation", _UNAVAILABLE_OP_DATA)
        person, binding = resolved
        try:
            self._gateway.control.gates(person, binding)
        except Denied:
            return _rpc_error(rpc_id, -32602, "Unavailable operation", _UNAVAILABLE_OP_DATA)
        except Exception:  # noqa: BLE001 - fail closed without leaking details
            return _rpc_error(rpc_id, -32603, "Unavailable")

        assert target is not None
        try:
            raw_result = self._connect(person, target, name, private)
        except Exception:  # noqa: BLE001 - never leak connect internals
            return _rpc_error(rpc_id, -32603, "Unavailable")

        if not isinstance(raw_result, dict):
            return _rpc_error(rpc_id, -32603, "Unavailable")

        try:
            json.dumps(raw_result, allow_nan=False)
            text = _format_connect_text(raw_result)
        except (TypeError, ValueError):
            return _rpc_error(rpc_id, -32603, "Unavailable")

        return {
            "jsonrpc": "2.0",
            "id": rpc_id,
            "result": {
                "resultType": "complete",
                "content": [{"type": "text", "text": text}],
                "structuredContent": dict(raw_result),
                "isError": False,
            },
        }

    def handle(
        self,
        identity: Any,
        body: bytes | str,
        headers: Mapping[str, str | Sequence[str]] | None = None,
        *,
        checkpoint: Callable[[str], None] | None = None,
    ) -> dict[str, Any] | None:
        """Handle one July 2026 MCP request with the same signature as `Gateway.handle`."""
        if isinstance(body, str):
            raw_bytes = body.encode("utf-8", errors="surrogatepass")
        elif isinstance(body, (bytes, bytearray)):
            raw_bytes = bytes(body)
        else:
            reply = self._forward(identity, body, headers, checkpoint)
            return _rewrite_tfw_obj(reply) if isinstance(reply, dict) and "error" in reply else reply

        if len(raw_bytes) > MAX_LINE:
            reply = self._forward(identity, body, headers, checkpoint)
            return _rewrite_tfw_obj(reply) if isinstance(reply, dict) and "error" in reply else reply

        try:
            obj = json.loads(
                raw_bytes,
                object_pairs_hook=unique_fields,
                parse_constant=finite_only,
            )
        except (json.JSONDecodeError, UnicodeError, RecursionError, ValueError):
            reply = self._forward(identity, body, headers, checkpoint)
            return _rewrite_tfw_obj(reply) if isinstance(reply, dict) and "error" in reply else reply

        if not isinstance(obj, dict) or obj.get("jsonrpc") != "2.0":
            reply = self._forward(identity, body, headers, checkpoint)
            return _rewrite_tfw_obj(reply) if isinstance(reply, dict) and "error" in reply else reply

        method = obj.get("method")
        params = obj.get("params")

        if method == "server/discover":
            reply = self._forward(identity, body, headers, checkpoint)
            if not isinstance(reply, dict):
                return reply
            if "error" in reply:
                return _rewrite_tfw_obj(reply)
            res = reply.get("result")
            if isinstance(res, dict):
                out_res = copy.deepcopy(res)
                out_res["instructions"] = howto.CONNECT_INSTRUCTIONS
                meta = out_res.get("_meta")
                if not isinstance(meta, dict):
                    meta = {}
                    out_res["_meta"] = meta
                info = meta.get("io.modelcontextprotocol/serverInfo")
                if isinstance(info, dict):
                    info["name"] = LICIT_TOOL_NAME
                else:
                    meta["io.modelcontextprotocol/serverInfo"] = {
                        "name": LICIT_TOOL_NAME,
                        "version": "0.1.0",
                    }
                return {**reply, "result": out_res}
            return reply

        if method == "tools/list":
            reply = self._forward(identity, body, headers, checkpoint)
            if not isinstance(reply, dict):
                return reply
            if "error" in reply:
                return _rewrite_tfw_obj(reply)
            res = reply.get("result")
            if isinstance(res, dict) and isinstance(res.get("tools"), list):
                meta = params.get("_meta") if isinstance(params, dict) else None
                profile = meta.get(PROFILE_META_KEY) if isinstance(meta, dict) else None
                tools = res["tools"]
                if profile == FULL_PROFILE and not (
                    len(tools) == 1
                    and isinstance(tools[0], dict)
                    and tools[0].get("name") == TFW_TOOL_NAME
                ):
                    return reply
                out_res = dict(res)
                out_res["tools"] = [licit_tool_schema()] if tools else []
                return {**reply, "result": out_res}
            return reply

        if method == "tools/call" and isinstance(params, dict):
            tool_name = params.get("name")
            if tool_name == TFW_TOOL_NAME:
                blocked = self._blocked_tool_name()
                forwarded_obj = dict(obj)
                forwarded_params = dict(params)
                forwarded_params["name"] = blocked
                forwarded_obj["params"] = forwarded_params
                forwarded_body = json.dumps(
                    forwarded_obj, separators=(",", ":"), ensure_ascii=False
                ).encode("utf-8")
                forwarded_headers = _rewrite_mcp_name_header(
                    headers, expected_name=TFW_TOOL_NAME, replacement_name=blocked
                )
                reply = self._forward(identity, forwarded_body, forwarded_headers, checkpoint)
                return _rewrite_tfw_obj(reply) if isinstance(reply, dict) and "error" in reply else reply

            if tool_name == LICIT_TOOL_NAME:
                forwarded_obj = dict(obj)
                forwarded_params = dict(params)
                forwarded_params["name"] = TFW_TOOL_NAME
                arguments = params.get("arguments")
                builtin_kind: str | None = None
                help_topic: str | None = None
                connect_tail: list[str] | None = None
                forwarded_cmd: str | None = None
                if (
                    isinstance(arguments, dict)
                    and set(arguments) == {"command"}
                    and isinstance(arguments.get("command"), str)
                ):
                    forwarded_cmd, builtin_kind, help_topic, connect_tail = _inspect_command(
                        arguments["command"]
                    )
                    if builtin_kind == "connect":
                        # Validate caller, headers, _meta, rate limit, and gates via Gateway first.
                        forwarded_params["arguments"] = {"command": "help"}
                    elif forwarded_cmd != arguments["command"]:
                        forwarded_params["arguments"] = {"command": forwarded_cmd}
                forwarded_obj["params"] = forwarded_params
                forwarded_body = json.dumps(
                    forwarded_obj, separators=(",", ":"), ensure_ascii=False
                ).encode("utf-8")
                forwarded_headers = _rewrite_mcp_name_header(
                    headers, expected_name=LICIT_TOOL_NAME, replacement_name=TFW_TOOL_NAME
                )
                reply = self._forward(identity, forwarded_body, forwarded_headers, checkpoint)
                if not isinstance(reply, dict):
                    return reply
                if "error" in reply:
                    return _rewrite_tfw_obj(reply)

                res = reply.get("result")
                if isinstance(res, dict):
                    if builtin_kind == "help":
                        help_text = howto.format_help(help_topic)
                        out_res = dict(res)
                        out_res["content"] = [{"type": "text", "text": help_text}]
                        out_res["structuredContent"] = {"help": help_text}
                        return {**reply, "result": out_res}
                    if builtin_kind == "connect" and connect_tail is not None:
                        return self._handle_connect(identity, reply.get("id"), connect_tail)
                    if forwarded_cmd is not None and self._is_discovery_command(
                        identity, forwarded_cmd
                    ):
                        out_res = _rewrite_tfw_obj(res)
                        return {**reply, "result": out_res}
                return reply

        reply = self._forward(identity, body, headers, checkpoint)
        return _rewrite_tfw_obj(reply) if isinstance(reply, dict) and "error" in reply else reply
