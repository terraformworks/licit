"""Licit's MCP door: wraps `core.mcp.Gateway` without modifying `core/`.

Inferred · Builder C2, 16 Dec 2026. Updated by Builder D2, 16 Dec 2026.

Exposes one tool named `licit` by default (full typed list when requested via
`_meta["io.modelcontextprotocol/profile"] == "full"`), attaches connect-time
`instructions` on `server/discover`, answers `help` / `help <topic>`, `whoami`,
and `connect <vendor-or-https-url> [--name NAME] [--private]` for authorized
active callers, treats calls naming `tfw` identically to unknown tools, and
rewrites only gateway-generated `tfw` usage text to `licit`.
"""

from __future__ import annotations

import copy
import ipaddress
import json
import re
import urllib.parse
from collections.abc import Callable, Mapping, Sequence
from typing import Any

from connectors.base import Denied
from core.command import (
    TFW_TOOL_NAME,
    CommandError,
    apply_output_shaping,
    encode_command_argv,
    parse_fields_spec,
    parse_max_chars,
    split_command,
)
from core.mcp import (
    CAPABILITIES,
    MAX_LINE,
    PROFILE_META_KEY,
    SINGLETON_HEADERS,
    VERSION_KEY,
    HeaderMismatchError,
    decode_header_value,
    finite_only,
    has_forbidden_key,
    tfw_tool_schema,
    unique_fields,
)

from . import howto, ports

LICIT_TOOL_NAME = "licit"
FULL_PROFILE = "full"

ConnectCallable = Callable[[str, str, str | None, bool], dict[str, Any]]

_TFW_GATEWAY_RE = re.compile(r"\btfw-gateway\b", re.IGNORECASE)
_TFW_WORD_RE = re.compile(r"\btfw\b", re.IGNORECASE)
_TFW_CMD_PREFIX_RE = re.compile(r"^tfw(?=\s|$)")
_TFW_USAGE_WORD_RE = re.compile(r"\btfw(?=\s|$)")
_VENDOR_TARGET_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_BLOCKED_CANDIDATES: tuple[str, ...] = ("__x", "__y", "__z", "__licit_unknown__")
_HEADER_MISMATCH_SENTINEL = "__licit_header_mismatch__"

MAX_CONNECT_TEXT_CHARS = 300
MAX_CONNECT_CODE_CHARS = 64
MAX_CONNECT_URL_CHARS = 2048

_CONNECT_HELP = (
    "Usage: licit connect <vendor-or-https-url> [--name NAME] [--private]\n"
    "\n"
    "Connect a vendor on Licit's list to this Licit.\n"
    "Options:\n"
    "  --name NAME   Connection name (lowercase letters and digits, e.g. notion)\n"
    "  --private     Make this a private connection (see `help private`)\n"
    "  -h, --help    Show this help\n"
)

_WHOAMI_HELP = (
    "Usage: licit whoami [--fields a,b] [--max-chars N]\n"
    "Show your person and caller name.\n"
)

_UNAVAILABLE_OP_DATA: dict[str, str] = {
    "code": "unavailable_operation",
    "hint": "Not available to you. Run `licit tools` to list your commands.",
}

_CONNECT_DENIED_CODES = frozenset({"refused", "denied", "bad_person"})
_CONNECT_INVALID_CODES = frozenset({"bad_target", "bad_name", "bad_request", "not_found", "name_taken"})


def licit_tool_schema() -> dict[str, Any]:
    """Single-tool MCP schema for Licit (`name="licit"`, same inputSchema as `tfw`)."""
    schema = copy.deepcopy(tfw_tool_schema())
    schema["name"] = LICIT_TOOL_NAME
    schema["description"] = howto.TOOL_DESCRIPTION
    return schema


def _rewrite_tfw_str(text: str) -> str:
    replaced = _TFW_GATEWAY_RE.sub(LICIT_TOOL_NAME, text)
    return _TFW_WORD_RE.sub(LICIT_TOOL_NAME, replaced)


def _rewrite_command_prefix(text: str) -> str:
    return _TFW_CMD_PREFIX_RE.sub(LICIT_TOOL_NAME, text)


def _rewrite_help_text(text: str) -> str:
    """Rewrite only gateway-generated `tfw` usage prefixes, never vendor descriptions or enums."""
    out_lines: list[str] = []
    for line in text.splitlines(keepends=True):
        if line.startswith("Usage: tfw "):
            out_lines.append("Usage: licit " + line[len("Usage: tfw ") :])
        elif line.startswith("Discovery: "):
            out_lines.append(
                "Discovery: " + _TFW_USAGE_WORD_RE.sub(LICIT_TOOL_NAME, line[len("Discovery: ") :])
            )
        elif line.startswith("Inputs:    tfw "):
            out_lines.append(
                "Inputs:    " + _TFW_USAGE_WORD_RE.sub(LICIT_TOOL_NAME, line[len("Inputs:    ") :])
            )
        elif line.startswith("  tfw "):
            out_lines.append("  licit " + line[len("  tfw ") :])
        elif line.startswith("Run `tfw "):
            out_lines.append("Run `licit " + line[len("Run `tfw ") :])
        else:
            out_lines.append(line)
    return "".join(out_lines)


def _rewrite_error_reply(reply: dict[str, Any]) -> dict[str, Any]:
    """Rewrite `tfw` references in gateway-generated JSON-RPC error messages and hints."""
    err = reply.get("error")
    if not isinstance(err, dict):
        return reply
    out_err = dict(err)
    if isinstance(out_err.get("message"), str):
        out_err["message"] = _rewrite_tfw_str(out_err["message"])
    data = out_err.get("data")
    if isinstance(data, dict):
        out_data = dict(data)
        if isinstance(out_data.get("hint"), str):
            out_data["hint"] = _rewrite_tfw_str(out_data["hint"])
        out_err["data"] = out_data
    return {**reply, "error": out_err}


def _rewrite_discovery_result(res: Mapping[str, Any]) -> dict[str, Any]:
    """Rewrite gateway-generated `tfw` prefixes in discovery replies without touching schemas or vendor text."""
    sc = res.get("structuredContent")
    if not isinstance(sc, dict):
        return dict(res)

    content = res.get("content")

    # 1. Help discovery reply: {"help": "..."} with matching single text block.
    if (
        set(sc) == {"help"}
        and isinstance(sc.get("help"), str)
        and isinstance(content, list)
        and len(content) == 1
        and isinstance(content[0], dict)
        and content[0].get("type") == "text"
        and content[0].get("text") == sc["help"]
    ):
        new_help = _rewrite_help_text(sc["help"])
        if new_help == sc["help"]:
            return dict(res)
        out_res = dict(res)
        out_res["structuredContent"] = {"help": new_help}
        out_res["content"] = [{"type": "text", "text": new_help}]
        return out_res

    # 2. Provider command list: {"provider": str, "commands": [{"command", "tool", "summary", [inputSchema]}]}
    if (
        set(sc) == {"provider", "commands"}
        and isinstance(sc.get("provider"), str)
        and isinstance(sc.get("commands"), list)
        and all(
            isinstance(item, dict)
            and isinstance(item.get("command"), str)
            and isinstance(item.get("tool"), str)
            and isinstance(item.get("summary"), str)
            and set(item) <= {"command", "tool", "summary", "inputSchema"}
            for item in sc["commands"]
        )
    ):
        changed = False
        new_cmds: list[dict[str, Any]] = []
        for item in sc["commands"]:
            new_cmd = _rewrite_command_prefix(item["command"])
            if new_cmd != item["command"]:
                changed = True
                new_cmds.append({**item, "command": new_cmd})
            else:
                new_cmds.append(item)
        if not changed:
            return dict(res)
        new_sc = {"provider": sc["provider"], "commands": new_cmds}
        out_res = dict(res)
        out_res["structuredContent"] = new_sc
        out_res["content"] = [{"type": "text", "text": json.dumps(new_sc, separators=(",", ":"))}]
        return out_res

    # 3. tools --long / --schemas: {"providers": {provider: [{"command", "name", "description", [inputSchema]}]}}
    if (
        set(sc) == {"providers"}
        and isinstance(sc.get("providers"), dict)
        and all(
            isinstance(k, str)
            and isinstance(v, list)
            and all(
                isinstance(item, dict)
                and isinstance(item.get("command"), str)
                and isinstance(item.get("name"), str)
                and isinstance(item.get("description"), str)
                and set(item) <= {"command", "name", "description", "inputSchema"}
                for item in v
            )
            for k, v in sc["providers"].items()
        )
    ):
        changed = False
        new_providers: dict[str, list[dict[str, Any]]] = {}
        for prov, items in sc["providers"].items():
            new_items: list[dict[str, Any]] = []
            for item in items:
                new_cmd = _rewrite_command_prefix(item["command"])
                if new_cmd != item["command"]:
                    changed = True
                    new_items.append({**item, "command": new_cmd})
                else:
                    new_items.append(item)
            new_providers[prov] = new_items
        if not changed:
            return dict(res)
        new_sc = {"providers": new_providers}
        out_res = dict(res)
        out_res["structuredContent"] = new_sc
        out_res["content"] = [{"type": "text", "text": json.dumps(new_sc, separators=(",", ":"))}]
        return out_res

    # 4. search: {"tools": [{"name", "command", "summary"}]}
    if (
        set(sc) == {"tools"}
        and isinstance(sc.get("tools"), list)
        and all(
            isinstance(item, dict)
            and set(item) == {"name", "command", "summary"}
            and isinstance(item.get("name"), str)
            and isinstance(item.get("command"), str)
            and isinstance(item.get("summary"), str)
            for item in sc["tools"]
        )
    ):
        changed = False
        new_tools: list[dict[str, Any]] = []
        for item in sc["tools"]:
            new_cmd = _rewrite_command_prefix(item["command"])
            if new_cmd != item["command"]:
                changed = True
                new_tools.append({**item, "command": new_cmd})
            else:
                new_tools.append(item)
        if not changed:
            return dict(res)
        new_sc = {"tools": new_tools}
        out_res = dict(res)
        out_res["structuredContent"] = new_sc
        out_res["content"] = [{"type": "text", "text": json.dumps(new_sc, separators=(",", ":"))}]
        return out_res

    return dict(res)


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


def _strip_prefix_shaping_tokens(
    tokens: Sequence[str],
) -> tuple[tuple[tuple[str, ...], ...] | None, int | None, list[str], int] | None:
    """Validate and strip leading `--fields` / `--max-chars` flags; return None if malformed."""
    items = list(tokens)
    fields: tuple[tuple[str, ...], ...] | None = None
    max_chars: int | None = None
    idx = 0
    while idx < len(items):
        tok = items[idx]
        if tok == "--fields" or tok.startswith("--fields="):
            if tok == "--fields":
                if idx + 1 >= len(items):
                    return None
                raw_fields = items[idx + 1]
                idx += 2
            else:
                raw_fields = tok.split("=", 1)[1]
                idx += 1
            try:
                fields = parse_fields_spec(raw_fields)
            except CommandError:
                return None
            continue
        if tok == "--max-chars" or tok.startswith("--max-chars="):
            if tok == "--max-chars":
                if idx + 1 >= len(items):
                    return None
                raw_mc = items[idx + 1]
                idx += 2
            else:
                raw_mc = tok.split("=", 1)[1]
                idx += 1
            try:
                max_chars = parse_max_chars(raw_mc)
            except CommandError:
                return None
            continue
        break
    return fields, max_chars, items[idx:], idx


def _encode_tokens_or_fallback(tokens: Sequence[str], fallback: str) -> str:
    if not tokens:
        return ""
    try:
        return encode_command_argv(tokens)
    except CommandError:
        return fallback


def _inspect_command(
    raw_command: str,
    *,
    blocked_name: str,
) -> tuple[
    str,
    str | None,
    str | None,
    list[str] | None,
    tuple[tuple[str, ...], ...] | None,
    int | None,
]:
    """Normalize a leading `licit` token, block `tfw` commands, and detect built-ins.

    Returns `(forwarded_command, builtin_kind, help_topic, builtin_tail, base_fields, base_max_chars)`.
    `builtin_kind` is `"help"`, `"connect"`, `"whoami"`, or `None`.
    If tokenization fails, returns `(raw_command, None, None, None, None, None)` so
    `Gateway` reports the exact parse error.
    """
    try:
        tokens = split_command(raw_command)
    except CommandError:
        return raw_command, None, None, None, None, None

    if tokens and tokens[0] == LICIT_TOOL_NAME:
        tokens = tokens[1:]
        forwarded = _encode_tokens_or_fallback(tokens, raw_command)
    else:
        forwarded = raw_command

    # A command starting with `tfw` must behave identically to an unknown tool.
    if tokens and tokens[0] == TFW_TOOL_NAME:
        rewritten = [blocked_name, *tokens[1:]]
        return _encode_tokens_or_fallback(rewritten, blocked_name), None, None, None, None, None

    stripped = _strip_prefix_shaping_tokens(tokens)
    if stripped is None:
        return forwarded, None, None, None, None, None

    base_fields, base_max_chars, rest, prefix_idx = stripped
    if not rest:
        return forwarded, None, None, None, base_fields, base_max_chars

    head = rest[0]
    tail = rest[1:]

    if head == TFW_TOOL_NAME:
        rewritten = [*tokens[:prefix_idx], blocked_name, *tail]
        fallback = _encode_tokens_or_fallback([*tokens[:prefix_idx], blocked_name], blocked_name)
        return _encode_tokens_or_fallback(rewritten, fallback), None, None, None, None, None

    if head == "help":
        if not tail or tail in (["-h"], ["--help"]):
            return forwarded, "help", None, None, base_fields, base_max_chars
        return forwarded, "help", " ".join(tail), None, base_fields, base_max_chars

    if head == "connect":
        return forwarded, "connect", None, tail, base_fields, base_max_chars

    if head == "whoami":
        return forwarded, "whoami", None, tail, base_fields, base_max_chars

    return forwarded, None, None, None, base_fields, base_max_chars


def _is_loopback_host(host: str) -> bool:
    low = host.lower()
    if low == "localhost":
        return True
    try:
        return ipaddress.ip_address(low).is_loopback
    except ValueError:
        return False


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


def _valid_connect_reply_url(url: Any, *, allow_loopback_http: bool) -> bool:
    if not isinstance(url, str) or not url or len(url) > MAX_CONNECT_URL_CHARS:
        return False
    if any(ord(ch) <= 0x20 or 0x7F <= ord(ch) <= 0x9F or not ch.isprintable() for ch in url):
        return False
    parsed = urllib.parse.urlsplit(url)
    if not parsed.hostname:
        return False
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        return False
    try:
        _ = parsed.port
    except ValueError:
        return False
    scheme = parsed.scheme.lower()
    if scheme == "https":
        return True
    if allow_loopback_http and scheme == "http" and _is_loopback_host(parsed.hostname):
        return True
    return False


def _sanitize_connect_text(raw: str, *, max_chars: int = MAX_CONNECT_TEXT_CHARS) -> str:
    """Strip control characters from connect text and clip to `max_chars`."""
    chars: list[str] = []
    for ch in raw:
        if ch in ("\r", "\n", "\t"):
            chars.append(" ")
        elif ord(ch) < 0x20 or 0x7F <= ord(ch) <= 0x9F or not ch.isprintable():
            continue
        else:
            chars.append(ch)
    cleaned = " ".join("".join(chars).split())
    return cleaned[:max_chars]


def _sanitize_connect_result(
    raw_result: Mapping[str, Any],
    *,
    allow_loopback_http: bool,
) -> dict[str, Any]:
    """Validate and sanitize a `connect` callable's reply dict. Raises `ValueError` on unsafe URLs or types."""
    out: dict[str, Any] = {}

    if "authorize_url" in raw_result and raw_result["authorize_url"] is not None:
        auth_url = raw_result["authorize_url"]
        if not _valid_connect_reply_url(auth_url, allow_loopback_http=allow_loopback_http):
            raise ValueError("invalid authorize_url")
        out["authorize_url"] = auth_url

    if "paste_url" in raw_result and raw_result["paste_url"] is not None:
        paste_url = raw_result["paste_url"]
        if not _valid_connect_reply_url(paste_url, allow_loopback_http=allow_loopback_http):
            raise ValueError("invalid paste_url")
        out["paste_url"] = paste_url

    if "note" in raw_result and raw_result["note"] is not None:
        note = raw_result["note"]
        if not isinstance(note, str):
            raise ValueError("invalid note")
        out["note"] = _sanitize_connect_text(note, max_chars=MAX_CONNECT_TEXT_CHARS)

    if "message" in raw_result and raw_result["message"] is not None:
        msg = raw_result["message"]
        if not isinstance(msg, str):
            raise ValueError("invalid message")
        out["message"] = _sanitize_connect_text(msg, max_chars=MAX_CONNECT_TEXT_CHARS)

    if "connection" in raw_result and raw_result["connection"] is not None:
        conn = raw_result["connection"]
        if not isinstance(conn, str):
            raise ValueError("invalid connection")
        out["connection"] = _sanitize_connect_text(conn, max_chars=MAX_CONNECT_CODE_CHARS)

    if "private" in raw_result and raw_result["private"] is not None:
        priv = raw_result["private"]
        if not isinstance(priv, bool):
            raise ValueError("invalid private flag")
        out["private"] = priv

    if "error" in raw_result and raw_result["error"] is not None:
        err = raw_result["error"]
        if not isinstance(err, str):
            raise ValueError("invalid error code")
        out["error"] = _sanitize_connect_text(err, max_chars=MAX_CONNECT_CODE_CHARS)

    return out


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

    if name is not None:
        if name in ports.RESERVED_CONNECTION_NAMES:
            return (
                False,
                None,
                None,
                False,
                {
                    "code": "invalid_argument",
                    "hint": "Reserved `--name`. Choose a different connection name.",
                },
            )
        if not ports.valid_connection_name(name):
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
        if len(name) > ports.PRIVATE_BASE_MAX:
            return (
                False,
                None,
                None,
                False,
                {
                    "code": "invalid_argument",
                    "hint": f"Invalid `--name`. Use at most {ports.PRIVATE_BASE_MAX} characters.",
                },
            )
        if not private and not ports.valid_shared_name(name):
            return (
                False,
                None,
                None,
                False,
                {
                    "code": "invalid_argument",
                    "hint": "Invalid `--name`. Choose a plain connection name.",
                },
            )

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


def _parse_whoami_tail(
    tail: Sequence[str],
    *,
    base_fields: tuple[tuple[str, ...], ...] | None,
    base_max_chars: int | None,
) -> tuple[bool, tuple[tuple[str, ...], ...] | None, int | None, dict[str, Any] | None]:
    """Parse `whoami` arguments (`-h`, `--help`, `--fields`, `--max-chars`)."""
    tokens = list(tail)
    fields = base_fields
    max_chars = base_max_chars
    idx = 0
    while idx < len(tokens):
        tok = tokens[idx]
        if tok in ("-h", "--help"):
            return True, None, None, None
        if tok == "--fields" or tok.startswith("--fields="):
            if tok == "--fields":
                if idx + 1 >= len(tokens):
                    return False, None, None, {"code": "invalid_fields", "hint": "Option `--fields` requires a value."}
                raw_fields = tokens[idx + 1]
                idx += 2
            else:
                raw_fields = tok.split("=", 1)[1]
                idx += 1
            try:
                fields = parse_fields_spec(raw_fields)
            except CommandError:
                return False, None, None, {"code": "invalid_fields", "hint": "Pass a comma-separated list of fields."}
            continue
        if tok == "--max-chars" or tok.startswith("--max-chars="):
            if tok == "--max-chars":
                if idx + 1 >= len(tokens):
                    return (
                        False,
                        None,
                        None,
                        {"code": "invalid_max_chars", "hint": "Option `--max-chars` requires a value."},
                    )
                raw_mc = tokens[idx + 1]
                idx += 2
            else:
                raw_mc = tok.split("=", 1)[1]
                idx += 1
            try:
                max_chars = parse_max_chars(raw_mc)
            except CommandError:
                return (
                    False,
                    None,
                    None,
                    {"code": "invalid_max_chars", "hint": "`--max-chars` must be a positive integer."},
                )
            continue
        if tok.startswith("-"):
            return (
                False,
                None,
                None,
                {"code": "unknown_option", "hint": "Unknown option. Run `licit whoami --help` for usage."},
            )
        return (
            False,
            None,
            None,
            {"code": "unexpected_positional", "hint": "`whoami` takes no arguments. Run `licit whoami --help` for usage."},
        )
    return False, fields, max_chars, None


def _format_connect_text(result: Mapping[str, Any]) -> str:
    note = result.get("note")
    note_str = note if isinstance(note, str) and note else ""

    auth_url = result.get("authorize_url")
    if isinstance(auth_url, str) and auth_url:
        base = f"Ask the person to open this link and approve: {auth_url}"
        return f"{base}\n{note_str}" if note_str else base
    paste_url = result.get("paste_url")
    if isinstance(paste_url, str) and paste_url:
        base = f"Ask the person to open this link and enter their key: {paste_url}"
        return f"{base}\n{note_str}" if note_str else base
    msg = result.get("message")
    if isinstance(msg, str) and msg:
        return msg
    if note_str:
        return note_str
    return json.dumps(result, separators=(",", ":"))


def _rewrite_mcp_name_header(
    headers: Mapping[str, str | Sequence[str]] | None,
    *,
    expected_name: str,
    replacement_name: str,
) -> Mapping[str, str | Sequence[str]] | None:
    """Rewrite a matching `Mcp-Name` header and ensure mismatches stay mismatched after rewrite."""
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
        if decoded == replacement_name:
            mismatch = (
                _HEADER_MISMATCH_SENTINEL
                if replacement_name != _HEADER_MISMATCH_SENTINEL
                else "__licit_header_mismatch_2__"
            )
            rewritten: dict[str, str | Sequence[str]] = dict(headers)
            rewritten[key] = [mismatch] if was_seq else mismatch
            return rewritten
        return headers

    rewritten = dict(headers)
    rewritten[key] = [replacement_name] if was_seq else replacement_name
    return rewritten


def _headers_match_tools_call(
    headers: Mapping[str, str | Sequence[str]],
    *,
    expected_name: str,
    version: str,
    require_headers: bool,
) -> bool:
    """Check whether `headers` satisfy July 2026 `tools/call` mirroring for `expected_name`."""
    seen: dict[str, str] = {}
    for raw_key, raw_val in headers.items():
        if not isinstance(raw_key, str):
            return False
        low = raw_key.lower()
        if low not in SINGLETON_HEADERS:
            continue
        if low in seen:
            return False
        if isinstance(raw_val, str):
            seen[low] = raw_val
        elif isinstance(raw_val, Sequence) and len(raw_val) == 1 and isinstance(raw_val[0], str):
            seen[low] = raw_val[0]
        else:
            return False

    hdr_version = seen.get("mcp-protocol-version")
    if hdr_version is None:
        if require_headers:
            return False
    elif hdr_version.strip(" \t") != version:
        return False

    hdr_method = seen.get("mcp-method")
    if hdr_method is None:
        if require_headers:
            return False
    elif hdr_method.strip(" \t") != "tools/call":
        return False

    hdr_name = seen.get("mcp-name")
    if hdr_name is None:
        if require_headers:
            return False
    else:
        try:
            if decode_header_value(hdr_name) != expected_name:
                return False
        except HeaderMismatchError:
            return False
    return True


def _headers_for_ping(
    headers: Mapping[str, str | Sequence[str]] | None,
) -> Mapping[str, str | Sequence[str]] | None:
    """Adapt validated `tools/call` headers to a `ping` gate probe."""
    if headers is None:
        return None
    out: dict[str, str | Sequence[str]] = {}
    for k, v in headers.items():
        low = k.lower()
        if low == "mcp-name":
            continue
        if low == "mcp-method":
            out[k] = ["ping"] if (isinstance(v, Sequence) and not isinstance(v, str)) else "ping"
            continue
        out[k] = v
    return out


class LicitDoor:
    """Wraps an unchanged `core.mcp.Gateway` with Licit's single-tool door."""

    def __init__(
        self,
        gateway: Any,
        *,
        connect: ConnectCallable | None = None,
        allow_loopback_http: bool = False,
    ) -> None:
        if (
            not callable(getattr(gateway, "handle", None))
            or getattr(gateway, "control", None) is None
            or getattr(gateway, "catalog", None) is None
        ):
            raise TypeError("gateway must be a core.mcp.Gateway instance")
        if connect is not None and not callable(connect):
            raise TypeError("connect must be callable or None")
        if not isinstance(allow_loopback_http, bool):
            raise TypeError("allow_loopback_http must be a bool")
        self._gateway = gateway
        self._connect = connect
        self._allow_loopback_http = allow_loopback_http

    def _blocked_tool_name(self) -> str:
        catalog = self._gateway.catalog
        providers = {entry.provider for entry in catalog.operations.values()}
        for candidate in _BLOCKED_CANDIDATES:
            if catalog.entry(candidate) is None and candidate not in providers:
                return candidate
        return "__licit_blocked_tool__"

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

    def _record_receipt(
        self,
        *,
        principal: str,
        binding: str,
        method: str,
        outcome: str,
        reason: str | None,
    ) -> None:
        self._gateway.control.receipt(
            principal=principal,
            binding=binding,
            method=method,
            provider=None,
            operation=None,
            outcome=outcome,
            reason=reason,
        )

    def _gate_builtin(
        self,
        identity: Any,
        obj: Mapping[str, Any],
        params: Mapping[str, Any],
        headers: Mapping[str, str | Sequence[str]] | None,
        checkpoint: Callable[[str], None] | None,
    ) -> tuple[bool, dict[str, Any] | None]:
        """Validate caller, headers, `_meta`, rate limit and gates via `ping` (writes no `allowed` receipt).

        Returns `(passed, error_or_none)`. When headers or envelope are malformed for
        `tools/call`, falls back to forwarding as `tools/call` so `Gateway` emits the exact error.
        """
        meta = params.get("_meta")
        envelope_ok = (
            not (set(obj) - {"jsonrpc", "id", "method", "params"})
            and type(obj.get("id")) in (str, int)
            and not (set(params) - {"_meta", "name", "arguments"})
            and isinstance(meta, dict)
            and isinstance(meta.get(VERSION_KEY), str)
            and isinstance(meta.get(CAPABILITIES), dict)
        )
        if not envelope_ok:
            return False, None

        assert isinstance(meta, dict)
        require_headers = bool(getattr(self._gateway, "require_headers", True))
        if headers is not None and not _headers_match_tools_call(
            headers,
            expected_name=LICIT_TOOL_NAME,
            version=meta[VERSION_KEY],
            require_headers=require_headers,
        ):
            return False, None

        ping_obj = {
            "jsonrpc": "2.0",
            "id": obj["id"],
            "method": "ping",
            "params": {"_meta": meta},
        }
        ping_body = json.dumps(ping_obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        gate_reply = self._forward(identity, ping_body, _headers_for_ping(headers), checkpoint)
        if not isinstance(gate_reply, dict):
            return True, gate_reply
        if "error" in gate_reply:
            return True, _rewrite_error_reply(gate_reply)
        return True, None

    def _resolve_active(
        self,
        identity: Any,
        rpc_id: Any,
    ) -> tuple[tuple[str, str] | None, dict[str, Any] | None]:
        resolved = self._gateway.control.resolve(identity)
        if resolved is None:
            return None, _rpc_error(rpc_id, -32602, "Unavailable operation", _UNAVAILABLE_OP_DATA)
        person, binding = resolved
        try:
            self._gateway.control.gates(person, binding)
        except Denied:
            return None, _rpc_error(rpc_id, -32602, "Unavailable operation", _UNAVAILABLE_OP_DATA)
        except Exception:  # noqa: BLE001 - fail closed without leaking details
            return None, _rpc_error(rpc_id, -32603, "Unavailable")
        return (person, binding), None

    def _handle_whoami(
        self,
        identity: Any,
        rpc_id: Any,
        tail: Sequence[str],
        *,
        base_fields: tuple[tuple[str, ...], ...] | None,
        base_max_chars: int | None,
    ) -> dict[str, Any]:
        active, err = self._resolve_active(identity, rpc_id)
        if err is not None:
            return err
        assert active is not None
        person, binding = active

        is_help, fields, max_chars, err_data = _parse_whoami_tail(
            tail, base_fields=base_fields, base_max_chars=base_max_chars
        )
        if is_help:
            try:
                self._record_receipt(
                    principal=person,
                    binding=binding,
                    method="tools/call",
                    outcome="allowed",
                    reason=None,
                )
            except Exception:  # noqa: BLE001
                return _rpc_error(rpc_id, -32603, "Unavailable")
            return {
                "jsonrpc": "2.0",
                "id": rpc_id,
                "result": {
                    "resultType": "complete",
                    "content": [{"type": "text", "text": _WHOAMI_HELP}],
                    "structuredContent": {"help": _WHOAMI_HELP},
                    "isError": False,
                },
            }
        if err_data is not None:
            try:
                self._record_receipt(
                    principal=person,
                    binding=binding,
                    method="tools/call",
                    outcome="invalid",
                    reason="invalid_params",
                )
            except Exception:  # noqa: BLE001
                return _rpc_error(rpc_id, -32603, "Unavailable")
            return _rpc_error(rpc_id, -32602, "Invalid params", err_data)

        payload = apply_output_shaping(
            {"person": person, "caller": binding},
            fields=fields,
            max_chars=max_chars,
        )
        try:
            self._record_receipt(
                principal=person,
                binding=binding,
                method="tools/call",
                outcome="allowed",
                reason=None,
            )
        except Exception:  # noqa: BLE001
            return _rpc_error(rpc_id, -32603, "Unavailable")

        return {
            "jsonrpc": "2.0",
            "id": rpc_id,
            "result": {
                "resultType": "complete",
                "content": [{"type": "text", "text": json.dumps(payload, separators=(",", ":"))}],
                "structuredContent": payload,
                "isError": False,
            },
        }

    def _handle_connect(
        self,
        identity: Any,
        rpc_id: Any,
        tail: Sequence[str],
    ) -> dict[str, Any]:
        active, err = self._resolve_active(identity, rpc_id)
        if err is not None:
            return err
        assert active is not None
        person, binding = active

        is_help, target, name, private, err_data = _parse_connect_tail(tail)
        if is_help:
            try:
                self._record_receipt(
                    principal=person,
                    binding=binding,
                    method="connect",
                    outcome="allowed",
                    reason=None,
                )
            except Exception:  # noqa: BLE001
                return _rpc_error(rpc_id, -32603, "Unavailable")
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
            try:
                self._record_receipt(
                    principal=person,
                    binding=binding,
                    method="connect",
                    outcome="invalid",
                    reason="invalid_params",
                )
            except Exception:  # noqa: BLE001
                return _rpc_error(rpc_id, -32603, "Unavailable")
            return _rpc_error(rpc_id, -32602, "Invalid params", err_data)

        if self._connect is None:
            msg = "Connecting new tools is not set up on this Licit."
            payload = {"configured": False, "message": msg}
            try:
                self._record_receipt(
                    principal=person,
                    binding=binding,
                    method="connect",
                    outcome="unavailable",
                    reason=None,
                )
            except Exception:  # noqa: BLE001
                return _rpc_error(rpc_id, -32603, "Unavailable")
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

        assert target is not None
        try:
            raw_result = self._connect(person, target, name, private)
        except Exception:  # noqa: BLE001 - never leak connect internals
            try:
                self._record_receipt(
                    principal=person,
                    binding=binding,
                    method="connect",
                    outcome="unavailable",
                    reason="broker_fault",
                )
            except Exception:  # noqa: BLE001
                pass
            return _rpc_error(rpc_id, -32603, "Unavailable")

        if not isinstance(raw_result, dict):
            try:
                self._record_receipt(
                    principal=person,
                    binding=binding,
                    method="connect",
                    outcome="unavailable",
                    reason="broker_fault",
                )
            except Exception:  # noqa: BLE001
                pass
            return _rpc_error(rpc_id, -32603, "Unavailable")

        try:
            clean_result = _sanitize_connect_result(
                raw_result, allow_loopback_http=self._allow_loopback_http
            )
            json.dumps(clean_result, allow_nan=False)
            text = _format_connect_text(clean_result)
        except (TypeError, ValueError):
            try:
                self._record_receipt(
                    principal=person,
                    binding=binding,
                    method="connect",
                    outcome="unavailable",
                    reason="broker_fault",
                )
            except Exception:  # noqa: BLE001
                pass
            return _rpc_error(rpc_id, -32603, "Unavailable")

        err_code = clean_result.get("error")
        if isinstance(err_code, str) and err_code:
            if err_code in _CONNECT_DENIED_CODES:
                outcome, reason = "denied", "broker_denied"
            elif err_code in _CONNECT_INVALID_CODES:
                outcome, reason = "invalid", "invalid_params"
            else:
                outcome, reason = "unavailable", "broker_unavailable"
        else:
            outcome, reason = "allowed", None

        try:
            self._record_receipt(
                principal=person,
                binding=binding,
                method="connect",
                outcome=outcome,
                reason=reason,
            )
        except Exception:  # noqa: BLE001
            return _rpc_error(rpc_id, -32603, "Unavailable")

        return {
            "jsonrpc": "2.0",
            "id": rpc_id,
            "result": {
                "resultType": "complete",
                "content": [{"type": "text", "text": text}],
                "structuredContent": clean_result,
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
            return _rewrite_error_reply(reply) if isinstance(reply, dict) and "error" in reply else reply

        if len(raw_bytes) > MAX_LINE:
            reply = self._forward(identity, body, headers, checkpoint)
            return _rewrite_error_reply(reply) if isinstance(reply, dict) and "error" in reply else reply

        try:
            obj = json.loads(
                raw_bytes,
                object_pairs_hook=unique_fields,
                parse_constant=finite_only,
            )
        except (json.JSONDecodeError, UnicodeError, RecursionError, ValueError):
            reply = self._forward(identity, body, headers, checkpoint)
            return _rewrite_error_reply(reply) if isinstance(reply, dict) and "error" in reply else reply

        if not isinstance(obj, dict) or obj.get("jsonrpc") != "2.0":
            reply = self._forward(identity, body, headers, checkpoint)
            return _rewrite_error_reply(reply) if isinstance(reply, dict) and "error" in reply else reply

        method = obj.get("method")
        params = obj.get("params")

        if method == "server/discover":
            reply = self._forward(identity, body, headers, checkpoint)
            if not isinstance(reply, dict):
                return reply
            if "error" in reply:
                return _rewrite_error_reply(reply)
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
                return _rewrite_error_reply(reply)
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
                out_res["tools"] = [licit_tool_schema()] if (tools or self._connect is not None) else []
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
                return _rewrite_error_reply(reply) if isinstance(reply, dict) and "error" in reply else reply

            if tool_name == LICIT_TOOL_NAME:
                arguments = params.get("arguments")
                builtin_kind: str | None = None
                help_topic: str | None = None
                builtin_tail: list[str] | None = None
                base_fields: tuple[tuple[str, ...], ...] | None = None
                base_max_chars: int | None = None
                forwarded_cmd: str | None = None
                if (
                    isinstance(arguments, dict)
                    and set(arguments) == {"command"}
                    and isinstance(arguments.get("command"), str)
                    and not has_forbidden_key(arguments)
                ):
                    (
                        forwarded_cmd,
                        builtin_kind,
                        help_topic,
                        builtin_tail,
                        base_fields,
                        base_max_chars,
                    ) = _inspect_command(
                        arguments["command"], blocked_name=self._blocked_tool_name()
                    )

                if builtin_kind in ("connect", "whoami") and builtin_tail is not None:
                    gated, gate_err = self._gate_builtin(identity, obj, params, headers, checkpoint)
                    if gated:
                        if gate_err is not None:
                            return gate_err
                        if builtin_kind == "connect":
                            return self._handle_connect(identity, obj.get("id"), builtin_tail)
                        return self._handle_whoami(
                            identity,
                            obj.get("id"),
                            builtin_tail,
                            base_fields=base_fields,
                            base_max_chars=base_max_chars,
                        )

                forwarded_obj = dict(obj)
                forwarded_params = dict(params)
                forwarded_params["name"] = TFW_TOOL_NAME
                if (
                    forwarded_cmd is not None
                    and isinstance(arguments, dict)
                    and forwarded_cmd != arguments.get("command")
                ):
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
                    return _rewrite_error_reply(reply)

                res = reply.get("result")
                if isinstance(res, dict):
                    if builtin_kind == "help":
                        help_text = howto.format_help(help_topic)
                        out_res = dict(res)
                        out_res["content"] = [{"type": "text", "text": help_text}]
                        out_res["structuredContent"] = {"help": help_text}
                        return {**reply, "result": out_res}
                    out_res = _rewrite_discovery_result(res)
                    return {**reply, "result": out_res}
                return reply

        reply = self._forward(identity, body, headers, checkpoint)
        return _rewrite_error_reply(reply) if isinstance(reply, dict) and "error" in reply else reply
