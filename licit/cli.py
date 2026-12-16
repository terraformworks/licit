#!/usr/bin/env python3
"""The `licit` command-line tool.

Inferred · Builder C2, 16 Dec 2026.

Device-signed HTTP client for a Licit front. Handles `login`, `logout`, `mcp`,
and passes every other command as one `tools/call` (`name="licit"`) to
`POST <url>/mcp`. Runs no other program and reads no other credential.
"""

from __future__ import annotations

import base64
import http.client
import ipaddress
import json
import math
import os
import re
import secrets
import socket
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any, BinaryIO, TextIO

from core.command import CommandError, encode_command_argv

from . import signing, wire

EXIT_OK = 0
EXIT_INVALID = 2
EXIT_NOT_SIGNED_IN = 3
EXIT_DENIED = 4
EXIT_UNAVAILABLE = 5

MCP_PROTOCOL_VERSION = "2026-07-28"
MCP_VERSION_META_KEY = "io.modelcontextprotocol/protocolVersion"
MCP_CAPABILITIES_META_KEY = "io.modelcontextprotocol/clientCapabilities"
LICIT_TOOL_NAME = "licit"

DEFAULT_TIMEOUT_S = 25.0
DEFAULT_LOGIN_TIMEOUT_S = 300.0
DEFAULT_POLL_INTERVAL_S = 2.0
MAX_RESPONSE_BYTES = 8 * 1024 * 1024
MAX_PAIR_RESPONSE_BYTES = 64 * 1024
MAX_HINT_CHARS = 1200
_READ_CHUNK_BYTES = 16 * 1024
_SAFE_HEADER_RE = re.compile(r"^[\x21-\x7e \t]+$")

CLI_HELP = """Usage: licit [options] <command> [args]

Licit gateway CLI. Outputs compact JSON (or plain help text) on stdout and
`{"error": ...}` on stderr.

Local commands:
  login --url URL [--label NAME]   Pair this device with a Licit front
  logout                           Delete this device's key and config
  mcp                              Run the stdio MCP bridge for an agent app

Gateway commands (checked server-side against your grants):
  licit tools                      List granted providers with tool counts
  licit <provider>                 List one provider's commands
  licit search <words>             Search your granted tools
  licit <provider> <resource> <verb> --help
  licit <provider> <resource> <verb> [arg] [--flag val] [--fields a,b] [--max-chars N]
  licit help [topic]               Read built-in Licit guides

Options:
  --url URL                        Override the configured Licit URL
  --timeout SEC                    Request timeout in seconds (default: 25)
  --pretty                         Pretty-print JSON output on stdout
  -h, --help                       Show this help

Exit codes:
  0 ok   2 invalid   3 not signed in   4 denied   5 unavailable
"""


class CliError(Exception):
    """Structured, secret-free CLI error carrying a fixed kind and exit code."""

    def __init__(
        self,
        kind: str,
        message: str,
        exit_code: int,
        *,
        code: str | None = None,
        hint: str | None = None,
    ) -> None:
        super().__init__(message)
        self.kind = kind
        self.message = message
        self.exit_code = exit_code
        self.code = code
        self.hint = hint

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"error": self.kind, "message": self.message}
        if self.code is not None:
            out["code"] = self.code
        if self.hint:
            out["hint"] = self.hint
        return out

    def __repr__(self) -> str:
        return f"CliError(kind={self.kind!r}, code={self.code!r}, exit_code={self.exit_code})"


def _is_loopback_host(host: str) -> bool:
    low = host.lower()
    if low == "localhost":
        return True
    try:
        return ipaddress.ip_address(low).is_loopback
    except ValueError:
        return False


def validate_licit_url(url: str) -> tuple[str, str]:
    """Validate a Licit front base URL. Refuses plain HTTP except loopback.

    Returns `(normalized_base_url, path_prefix)`.
    """
    if not isinstance(url, str) or not url or any(ch in url for ch in "\r\n\x00 \t"):
        raise CliError("invalid", "Invalid URL.", EXIT_INVALID, code="invalid_url")
    parsed = urllib.parse.urlsplit(url)
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise CliError(
            "invalid", "URL must not contain credentials.", EXIT_INVALID, code="userinfo_forbidden"
        )
    if parsed.fragment or parsed.query:
        raise CliError(
            "invalid", "URL must not contain a query or fragment.", EXIT_INVALID, code="invalid_url"
        )
    if not parsed.hostname:
        raise CliError("invalid", "URL is missing a host.", EXIT_INVALID, code="invalid_url")
    try:
        _ = parsed.port
    except ValueError:
        raise CliError("invalid", "URL has an invalid port.", EXIT_INVALID, code="invalid_url")

    scheme = parsed.scheme.lower()
    if scheme == "https":
        pass
    elif scheme == "http" and _is_loopback_host(parsed.hostname):
        pass
    else:
        raise CliError(
            "invalid",
            "HTTPS URL is required (plain HTTP is allowed only for loopback).",
            EXIT_INVALID,
            code="https_required",
        )

    raw_path = parsed.path.rstrip("/")
    if raw_path.endswith("/mcp"):
        raw_path = raw_path[: -len("/mcp")]
    base = urllib.parse.urlunsplit((scheme, parsed.netloc, raw_path, "", ""))
    return base, raw_path


def _default_label() -> str:
    raw = socket.gethostname().strip()
    cleaned = "".join(ch for ch in raw if ch.isprintable() and ch not in "\r\n\t")[:64]
    return cleaned or "device"


def _validate_label(label: str) -> str:
    cleaned = label.strip()
    if not cleaned or len(cleaned) > 64 or not all(
        ch.isprintable() and ch not in "\r\n\t" for ch in cleaned
    ):
        raise CliError(
            "invalid",
            "Device label must be 1 to 64 printable characters.",
            EXIT_INVALID,
            code="invalid_label",
        )
    return cleaned


def licit_home(env: Mapping[str, str] | None = None) -> Path:
    """Return the Licit state directory (`LICIT_HOME`, or `~/.config/licit`)."""
    source = os.environ if env is None else env
    override = source.get("LICIT_HOME", "").strip()
    if override:
        return Path(override).expanduser()
    return Path.home() / ".config" / "licit"


def _key_path(home: Path) -> Path:
    return home / "device.key"


def _config_path(home: Path) -> Path:
    return home / "config.json"


def _write_private_json(path: Path, payload: Mapping[str, Any]) -> None:
    data = json.dumps(payload, separators=(",", ":"), sort_keys=True, ensure_ascii=True).encode(
        "ascii"
    ) + b"\n"
    tmp = path.with_name(f".{path.name}.{secrets.token_hex(6)}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, data)
    finally:
        os.close(fd)
    os.replace(tmp, path)


def load_config(home: Path) -> dict[str, Any]:
    """Read `LICIT_HOME/config.json` without reading any secret."""
    cfg_path = _config_path(home)
    if not cfg_path.is_file():
        raise CliError(
            "not_signed_in",
            "Not logged in; run `licit login --url <url>`.",
            EXIT_NOT_SIGNED_IN,
            code="not_signed_in",
        )
    try:
        obj = wire.strict_json(cfg_path.read_bytes())
    except (OSError, ValueError):
        raise CliError(
            "invalid",
            "Config file is unreadable or malformed; run `licit logout` and `licit login`.",
            EXIT_INVALID,
            code="bad_config",
        ) from None
    if not isinstance(obj, dict) or not isinstance(obj.get("url"), str) or not obj["url"].strip():
        raise CliError(
            "invalid",
            "Config file is missing a valid `url`.",
            EXIT_INVALID,
            code="bad_config",
        )
    return obj


def load_device_signer(home: Path) -> signing.PrivateKey:
    """Load `LICIT_HOME/device.key` through `signing.load_private_key`."""
    path = _key_path(home)
    try:
        return signing.load_private_key(path)
    except FileNotFoundError:
        raise CliError(
            "not_signed_in",
            "Not logged in; run `licit login --url <url>`.",
            EXIT_NOT_SIGNED_IN,
            code="not_signed_in",
        ) from None
    except PermissionError:
        raise CliError(
            "not_signed_in",
            "Device key file permissions are too open; expected 0600.",
            EXIT_NOT_SIGNED_IN,
            code="bad_key_permissions",
        ) from None
    except (OSError, ValueError, signing.SigningUnavailable):
        raise CliError(
            "not_signed_in",
            "Device key could not be loaded; run `licit logout` and `licit login`.",
            EXIT_NOT_SIGNED_IN,
            code="bad_device_key",
        ) from None


class _RefuseRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> None:
        return None


def _build_strict_opener() -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        _RefuseRedirects(),
    )


def _read_bounded(
    stream: Any,
    max_bytes: int,
    *,
    deadline: float,
    monotonic: Callable[[], float] = time.monotonic,
) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while True:
        if deadline - monotonic() <= 0:
            raise CliError("unavailable", "Request timed out.", EXIT_UNAVAILABLE, code="timeout")
        budget = min(_READ_CHUNK_BYTES, max_bytes + 1 - total)
        read1 = getattr(stream, "read1", None)
        chunk = read1(budget) if callable(read1) else stream.read(budget)
        if not isinstance(chunk, bytes):
            raise CliError(
                "unavailable", "Invalid HTTP response stream.", EXIT_UNAVAILABLE, code="invalid_response"
            )
        if monotonic() > deadline:
            raise CliError("unavailable", "Request timed out.", EXIT_UNAVAILABLE, code="timeout")
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise CliError(
                "unavailable",
                "Gateway response exceeded size limit.",
                EXIT_UNAVAILABLE,
                code="response_oversized",
            )
        chunks.append(chunk)
    return b"".join(chunks)


def _http_post(
    *,
    opener: Any,
    url: str,
    body: bytes,
    headers: Mapping[str, str],
    timeout_s: float,
    max_response_bytes: int,
    monotonic: Callable[[], float] = time.monotonic,
) -> tuple[int, bytes]:
    req = urllib.request.Request(url, data=body, method="POST")
    for k, v in headers.items():
        req.add_header(k, v)

    deadline = monotonic() + timeout_s
    remaining = deadline - monotonic()
    if remaining <= 0:
        raise CliError("unavailable", "Request timed out.", EXIT_UNAVAILABLE, code="timeout")

    try:
        with opener.open(req, timeout=remaining) as resp:
            status = int(getattr(resp, "status", 200))
            if 300 <= status < 400:
                raise CliError(
                    "unavailable", "HTTP redirect refused.", EXIT_UNAVAILABLE, code="redirect_refused"
                )
            raw = _read_bounded(resp, max_response_bytes, deadline=deadline, monotonic=monotonic)
            return status, raw
    except CliError:
        raise
    except urllib.error.HTTPError as exc:
        status = int(exc.code)
        try:
            if 300 <= status < 400:
                raise CliError(
                    "unavailable", "HTTP redirect refused.", EXIT_UNAVAILABLE, code="redirect_refused"
                ) from None
            raw = _read_bounded(exc, max_response_bytes, deadline=deadline, monotonic=monotonic)
            return status, raw
        finally:
            exc.close()
    except TimeoutError:
        raise CliError("unavailable", "Request timed out.", EXIT_UNAVAILABLE, code="timeout") from None
    except (urllib.error.URLError, http.client.HTTPException, OSError):
        raise CliError(
            "unavailable",
            "Licit front is unreachable.",
            EXIT_UNAVAILABLE,
            code="network_unavailable",
        ) from None


def encode_mcp_header_value(value: str) -> str:
    """Encode an MCP 2026-07-28 header value with `=?base64?...?=` when required."""
    needs_b64 = (
        not value
        or value[0] in (" ", "\t")
        or value[-1] in (" ", "\t")
        or (value.startswith("=?base64?") and value.endswith("?="))
        or any(not (0x21 <= ord(ch) <= 0x7E or ch in (" ", "\t")) for ch in value)
    )
    if not needs_b64:
        return value
    encoded = base64.b64encode(value.encode("utf-8")).decode("ascii")
    return f"=?base64?{encoded}?="


def build_mcp_headers(payload: Mapping[str, Any]) -> dict[str, str]:
    """Build July 2026 MCP routing headers matching `core/mcp.py`."""
    method = payload.get("method")
    if (
        not isinstance(method, str)
        or not method
        or method[0] in (" ", "\t")
        or method[-1] in (" ", "\t")
        or not _SAFE_HEADER_RE.fullmatch(method)
    ):
        raise CliError("invalid", "Invalid MCP method.", EXIT_INVALID)

    params = payload.get("params")
    meta = params.get("_meta") if isinstance(params, Mapping) else None
    proto_ver = (
        meta.get(MCP_VERSION_META_KEY)
        if isinstance(meta, Mapping) and isinstance(meta.get(MCP_VERSION_META_KEY), str)
        else MCP_PROTOCOL_VERSION
    )
    headers: dict[str, str] = {
        "MCP-Protocol-Version": proto_ver,
        "Mcp-Method": method,
    }
    if method == "tools/call":
        if not isinstance(params, Mapping) or not isinstance(params.get("name"), str):
            raise CliError("invalid", "Missing tool name for tools/call.", EXIT_INVALID)
        headers["Mcp-Name"] = encode_mcp_header_value(params["name"])
    return headers


def _safe_hint(data: Any) -> str | None:
    if not isinstance(data, Mapping):
        return None
    raw = data.get("hint")
    if not isinstance(raw, str):
        return None
    cleaned = "".join(ch if ch.isprintable() else " " for ch in raw).strip()
    return cleaned[:MAX_HINT_CHARS] if cleaned else None


def _map_rpc_error(err: Mapping[str, Any]) -> CliError:
    code = err.get("code")
    raw_msg = err.get("message")
    msg = raw_msg.strip() if isinstance(raw_msg, str) and raw_msg.strip() else "Gateway error"
    safe_msg = msg[:200]
    hint = _safe_hint(err.get("data"))

    if code == -32602:
        if safe_msg == "Unavailable operation":
            return CliError(
                "denied", safe_msg, EXIT_DENIED, code="unavailable_operation", hint=hint
            )
        return CliError("invalid", safe_msg, EXIT_INVALID, code="invalid_params", hint=hint)
    if code in (-32700, -32600, -32601, -32020, -32022):
        return CliError("invalid", safe_msg, EXIT_INVALID, code=f"rpc_{code}")
    if code == -32029:
        return CliError("unavailable", safe_msg, EXIT_UNAVAILABLE, code="rate_limited")
    if code == -32603:
        return CliError("unavailable", safe_msg, EXIT_UNAVAILABLE, code="gateway_unavailable")
    return CliError("unavailable", safe_msg, EXIT_UNAVAILABLE, code="rpc_error")


class LicitClient:
    """Device-signed HTTP client talking to a Licit front."""

    def __init__(
        self,
        base_url: str,
        signer: signing.PrivateKey,
        *,
        timeout_s: float = DEFAULT_TIMEOUT_S,
        max_response_bytes: int = MAX_RESPONSE_BYTES,
        clock: Callable[[], float] = time.time,
        monotonic: Callable[[], float] = time.monotonic,
        nonce_factory: Callable[[], str] | None = None,
        opener: Any = None,
    ) -> None:
        if not isinstance(signer, signing.PrivateKey):
            raise TypeError("signer must be a signing.PrivateKey")
        if isinstance(timeout_s, bool) or not isinstance(timeout_s, (int, float)) or not math.isfinite(
            timeout_s
        ) or timeout_s <= 0:
            raise ValueError("timeout_s must be a positive finite number")
        if type(max_response_bytes) is not int or max_response_bytes <= 0:
            raise ValueError("max_response_bytes must be a positive integer")
        if not callable(clock) or not callable(monotonic):
            raise ValueError("clock and monotonic must be callable")

        normalized, path_prefix = validate_licit_url(base_url)
        try:
            origin = wire.normalize_origin(normalized)
        except ValueError:
            raise CliError("invalid", "Invalid URL origin.", EXIT_INVALID, code="invalid_url") from None
        self._base_url = normalized
        self._origin = origin
        self._path_prefix = path_prefix
        self._signer = signer
        self._device_id = signing.key_id(signer.public_bytes())
        self._timeout_s = float(timeout_s)
        self._max_response_bytes = max_response_bytes
        self._clock = clock
        self._monotonic = monotonic
        self._nonce_factory = nonce_factory if nonce_factory is not None else lambda: secrets.token_hex(16)
        self._opener = opener if opener is not None else _build_strict_opener()
        self._next_id = 0

    def __repr__(self) -> str:
        return f"LicitClient(url={self._base_url!r}, device_id={self._device_id!r})"

    @property
    def base_url(self) -> str:
        return self._base_url

    @property
    def device_id(self) -> str:
        return self._device_id

    def post_signed(
        self,
        path: str,
        body: bytes,
        *,
        extra_headers: Mapping[str, str] | None = None,
        timeout_s: float | None = None,
        max_response_bytes: int | None = None,
    ) -> tuple[int, bytes]:
        """Sign and POST `body` to `<base_url><path>` with a fresh nonce."""
        if not isinstance(path, str) or not path.startswith("/"):
            raise ValueError("path must start with '/'")
        full_path = f"{self._path_prefix}{path}"
        now = max(1, int(self._clock()))
        nonce = self._nonce_factory()
        sig_headers = wire.sign_request(
            self._signer,
            origin=self._origin,
            method="POST",
            path=full_path,
            body=body,
            now=now,
            nonce=nonce,
        )
        headers: dict[str, str] = {
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        if extra_headers:
            headers.update(extra_headers)
        headers.update(sig_headers)
        return _http_post(
            opener=self._opener,
            url=f"{self._base_url}{path}",
            body=body,
            headers=headers,
            timeout_s=self._timeout_s if timeout_s is None else timeout_s,
            max_response_bytes=(
                self._max_response_bytes if max_response_bytes is None else max_response_bytes
            ),
            monotonic=self._monotonic,
        )

    def post_mcp(self, payload: Mapping[str, Any]) -> tuple[int, bytes]:
        """Device-sign and POST one JSON-RPC payload to `/mcp` with July 2026 headers."""
        mcp_headers = build_mcp_headers(payload)
        body = json.dumps(payload, separators=(",", ":"), ensure_ascii=True).encode("ascii")
        return self.post_signed("/mcp", body, extra_headers=mcp_headers)

    def rpc(
        self,
        method: str,
        *,
        tool_name: str | None = None,
        arguments: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Send one July 2026 MCP JSON-RPC request and return its `result` dict."""
        self._next_id += 1
        rpc_id = self._next_id
        params: dict[str, Any] = {
            "_meta": {
                MCP_VERSION_META_KEY: MCP_PROTOCOL_VERSION,
                MCP_CAPABILITIES_META_KEY: {},
            }
        }
        if method == "tools/call":
            if not isinstance(tool_name, str) or not tool_name:
                raise CliError("invalid", "Tool name is required.", EXIT_INVALID)
            params["name"] = tool_name
            params["arguments"] = {} if arguments is None else arguments
        payload: dict[str, Any] = {
            "jsonrpc": "2.0",
            "id": rpc_id,
            "method": method,
            "params": params,
        }
        status, raw = self.post_mcp(payload)
        if status == 401:
            raise CliError(
                "not_signed_in",
                "Device not authorized; run `licit login`.",
                EXIT_NOT_SIGNED_IN,
                code="unauthorized",
            )
        if status == 403:
            raise CliError("denied", "Access denied by gateway.", EXIT_DENIED, code="forbidden")
        if status == 429 and not raw.strip():
            raise CliError("unavailable", "Rate limit exceeded.", EXIT_UNAVAILABLE, code="rate_limited")
        if not raw.strip():
            raise CliError(
                "unavailable",
                f"Empty response from gateway (HTTP {status}).",
                EXIT_UNAVAILABLE,
                code="empty_response",
            )
        try:
            resp_obj = wire.strict_json(raw)
        except ValueError:
            raise CliError(
                "unavailable",
                f"Invalid JSON response from gateway (HTTP {status}).",
                EXIT_UNAVAILABLE,
                code="invalid_response",
            ) from None
        if not isinstance(resp_obj, dict) or resp_obj.get("jsonrpc") != "2.0":
            raise CliError(
                "unavailable",
                f"Unexpected non-JSON-RPC response (HTTP {status}).",
                EXIT_UNAVAILABLE,
                code="invalid_response",
            )
        err = resp_obj.get("error")
        if isinstance(err, Mapping):
            raise _map_rpc_error(err)
        resp_id = resp_obj.get("id")
        if type(resp_id) is not type(rpc_id) or resp_id != rpc_id:
            raise CliError(
                "unavailable",
                "Gateway JSON-RPC response id mismatch.",
                EXIT_UNAVAILABLE,
                code="id_mismatch",
            )
        result = resp_obj.get("result")
        if not isinstance(result, dict):
            raise CliError(
                "unavailable",
                "Gateway JSON-RPC response missing result object.",
                EXIT_UNAVAILABLE,
                code="invalid_response",
            )
        return result

    def call_command(self, argv: Sequence[str]) -> dict[str, Any]:
        """Encode `argv` and invoke the gateway's single `licit` tool."""
        try:
            encoded = encode_command_argv(argv)
        except CommandError as exc:
            raise CliError("invalid", exc.message, EXIT_INVALID, code=exc.code) from None

        result = self.rpc("tools/call", tool_name=LICIT_TOOL_NAME, arguments={"command": encoded})
        if result.get("isError") is True:
            raise CliError("unavailable", "Tool execution failed.", EXIT_UNAVAILABLE, code="tool_error")
        structured = result.get("structuredContent")
        if isinstance(structured, dict):
            return structured
        content_items = result.get("content")
        if isinstance(content_items, list) and content_items:
            first = content_items[0]
            if isinstance(first, dict) and isinstance(first.get("text"), str):
                try:
                    parsed = wire.strict_json(first["text"].encode("utf-8"))
                    if isinstance(parsed, dict):
                        return parsed
                except ValueError:
                    pass
                return {"text": first["text"]}
        return result


def load_client_from_home(
    *,
    env: Mapping[str, str] | None = None,
    url_override: str | None = None,
    timeout_s: float = DEFAULT_TIMEOUT_S,
    clock: Callable[[], float] = time.time,
    monotonic: Callable[[], float] = time.monotonic,
    opener: Any = None,
) -> LicitClient:
    """Load the paired device key and config from `LICIT_HOME` and build a `LicitClient`."""
    home = licit_home(env)
    cfg = load_config(home)
    signer = load_device_signer(home)
    url = url_override.strip() if isinstance(url_override, str) and url_override.strip() else cfg["url"]
    return LicitClient(
        url,
        signer,
        timeout_s=timeout_s,
        clock=clock,
        monotonic=monotonic,
        opener=opener,
    )


def _dump_json(obj: Any, *, pretty: bool) -> str:
    if pretty:
        return json.dumps(obj, indent=2, sort_keys=False) + "\n"
    return json.dumps(obj, separators=(",", ":")) + "\n"


def _parse_positive_float(raw: str, flag: str) -> float:
    try:
        val = float(raw)
    except ValueError:
        raise CliError("invalid", f"{flag} must be a positive number.", EXIT_INVALID) from None
    if not math.isfinite(val) or val <= 0:
        raise CliError("invalid", f"{flag} must be a positive number.", EXIT_INVALID)
    return val


def _parse_global_prefix(argv: Sequence[str]) -> tuple[dict[str, Any], list[str]]:
    opts: dict[str, Any] = {
        "pretty": False,
        "url": None,
        "timeout": DEFAULT_TIMEOUT_S,
        "help": False,
    }
    tokens = list(argv)
    idx = 0
    while idx < len(tokens):
        tok = tokens[idx]
        if tok == "--":
            idx += 1
            break
        if tok in ("-h", "--help"):
            opts["help"] = True
            idx += 1
            continue
        if tok == "--pretty":
            opts["pretty"] = True
            idx += 1
            continue
        if tok == "--url" or tok.startswith("--url="):
            if tok == "--url":
                if idx + 1 >= len(tokens):
                    raise CliError("invalid", "--url requires a value.", EXIT_INVALID)
                opts["url"] = tokens[idx + 1]
                idx += 2
            else:
                opts["url"] = tok.split("=", 1)[1]
                idx += 1
            continue
        if tok == "--timeout" or tok.startswith("--timeout="):
            if tok == "--timeout":
                if idx + 1 >= len(tokens):
                    raise CliError("invalid", "--timeout requires a value.", EXIT_INVALID)
                opts["timeout"] = _parse_positive_float(tokens[idx + 1], "--timeout")
                idx += 2
            else:
                opts["timeout"] = _parse_positive_float(tok.split("=", 1)[1], "--timeout")
                idx += 1
            continue
        if (
            tok.startswith("-")
            and tok not in ("--fields", "--max-chars")
            and not tok.startswith(("--fields=", "--max-chars="))
        ):
            raise CliError("invalid", f"Unknown global option `{tok}`.", EXIT_INVALID)
        break
    return opts, tokens[idx:]


def _strip_passthrough_pretty(argv: Sequence[str], opts: dict[str, Any]) -> list[str]:
    out: list[str] = []
    after_dash = False
    for tok in argv:
        if not after_dash and tok == "--":
            after_dash = True
            out.append(tok)
            continue
        if not after_dash and tok == "--pretty":
            opts["pretty"] = True
            continue
        out.append(tok)
    return out


def _handle_login(
    argv: Sequence[str],
    opts: dict[str, Any],
    *,
    env: Mapping[str, str] | None,
    stdout: TextIO,
    stderr: TextIO,
    opener: Any = None,
    clock: Callable[[], float] = time.time,
    monotonic: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
) -> int:
    url: str | None = opts.get("url")
    label: str | None = None
    login_timeout_s = DEFAULT_LOGIN_TIMEOUT_S
    poll_interval_s = DEFAULT_POLL_INTERVAL_S
    pretty = bool(opts.get("pretty"))

    tokens = list(argv)
    idx = 0
    while idx < len(tokens):
        tok = tokens[idx]
        if tok in ("-h", "--help"):
            stdout.write(
                "Usage: licit login --url URL [--label NAME] [--timeout SEC] [--poll-interval SEC] [--pretty]\n"
            )
            return EXIT_OK
        if tok == "--pretty":
            pretty = True
            idx += 1
            continue
        if tok == "--url" or tok.startswith("--url="):
            if tok == "--url":
                if idx + 1 >= len(tokens):
                    raise CliError("invalid", "--url requires a value.", EXIT_INVALID)
                url = tokens[idx + 1]
                idx += 2
            else:
                url = tok.split("=", 1)[1]
                idx += 1
            continue
        if tok == "--label" or tok.startswith("--label="):
            if tok == "--label":
                if idx + 1 >= len(tokens):
                    raise CliError("invalid", "--label requires a value.", EXIT_INVALID)
                label = tokens[idx + 1]
                idx += 2
            else:
                label = tok.split("=", 1)[1]
                idx += 1
            continue
        if tok == "--timeout" or tok.startswith("--timeout="):
            if tok == "--timeout":
                if idx + 1 >= len(tokens):
                    raise CliError("invalid", "--timeout requires a value.", EXIT_INVALID)
                login_timeout_s = _parse_positive_float(tokens[idx + 1], "--timeout")
                idx += 2
            else:
                login_timeout_s = _parse_positive_float(tok.split("=", 1)[1], "--timeout")
                idx += 1
            continue
        if tok == "--poll-interval" or tok.startswith("--poll-interval="):
            if tok == "--poll-interval":
                if idx + 1 >= len(tokens):
                    raise CliError("invalid", "--poll-interval requires a value.", EXIT_INVALID)
                poll_interval_s = _parse_positive_float(tokens[idx + 1], "--poll-interval")
                idx += 2
            else:
                poll_interval_s = _parse_positive_float(tok.split("=", 1)[1], "--poll-interval")
                idx += 1
            continue
        raise CliError("invalid", f"Unknown login option `{tok}`.", EXIT_INVALID)

    if not url:
        raise CliError("invalid", "`--url` is required for `licit login`.", EXIT_INVALID, code="missing_url")

    base_url, _ = validate_licit_url(url)
    clean_label = _validate_label(label if label is not None else _default_label())

    home = licit_home(env)
    key_file = _key_path(home)
    if key_file.exists():
        raise CliError(
            "invalid",
            "Device already has a key in LICIT_HOME; run `licit logout` first.",
            EXIT_INVALID,
            code="already_logged_in",
        )

    signer = signing.PrivateKey.generate()
    pub_bytes = signer.public_bytes()
    expected_id = signing.key_id(pub_bytes)

    http_opener = opener if opener is not None else _build_strict_opener()
    start_body = wire.canonical({"public_key": wire.b64u(pub_bytes), "label": clean_label})
    status, raw = _http_post(
        opener=http_opener,
        url=f"{base_url}/pair/start",
        body=start_body,
        headers={"Content-Type": "application/json", "Accept": "application/json"},
        timeout_s=float(opts["timeout"]),
        max_response_bytes=MAX_PAIR_RESPONSE_BYTES,
        monotonic=monotonic,
    )
    if status == 429:
        raise CliError("unavailable", "Too many pairing requests; try again later.", EXIT_UNAVAILABLE, code="rate_limited")
    if status == 400:
        raise CliError("invalid", "Pairing request rejected by front.", EXIT_INVALID, code="pair_rejected")
    if status != 200:
        raise CliError(
            "unavailable",
            f"Pairing start failed (HTTP {status}).",
            EXIT_UNAVAILABLE,
            code="pair_failed",
        )

    try:
        start_resp = wire.strict_json(raw)
    except ValueError:
        raise CliError(
            "unavailable", "Invalid JSON from /pair/start.", EXIT_UNAVAILABLE, code="invalid_response"
        ) from None
    if (
        not isinstance(start_resp, dict)
        or start_resp.get("device_id") != expected_id
        or not isinstance(start_resp.get("code"), str)
        or not start_resp["code"].strip()
    ):
        raise CliError(
            "unavailable", "Unexpected response from /pair/start.", EXIT_UNAVAILABLE, code="invalid_response"
        )
    pair_code = start_resp["code"].strip()

    home.mkdir(parents=True, exist_ok=True)
    os.chmod(home, 0o700)
    signing.save_private_key(signer, key_file)
    _write_private_json(
        _config_path(home),
        {"url": base_url, "device_id": expected_id, "label": clean_label},
    )

    stderr.write(
        f"Pairing code: {pair_code}\n"
        f"Approve this device on your Licit host with code {pair_code} (device {expected_id}).\n"
        "Waiting for approval...\n"
    )
    stderr.flush()

    client = LicitClient(
        base_url,
        signer,
        timeout_s=float(opts["timeout"]),
        clock=clock,
        monotonic=monotonic,
        opener=http_opener,
    )
    deadline = monotonic() + login_timeout_s
    while True:
        remaining = deadline - monotonic()
        if remaining <= 0:
            raise CliError(
                "unavailable",
                "Timed out waiting for device approval.",
                EXIT_UNAVAILABLE,
                code="pairing_timeout",
            )
        try:
            p_status, p_raw = client.post_signed(
                "/pair/status",
                b"{}",
                timeout_s=min(float(opts["timeout"]), remaining),
                max_response_bytes=MAX_PAIR_RESPONSE_BYTES,
            )
        except CliError as exc:
            if exc.code == "timeout" and monotonic() >= deadline:
                raise CliError(
                    "unavailable",
                    "Timed out waiting for device approval.",
                    EXIT_UNAVAILABLE,
                    code="pairing_timeout",
                ) from None
            raise
        if p_status == 401:
            raise CliError(
                "denied",
                "Device pairing expired or was rejected.",
                EXIT_DENIED,
                code="pairing_rejected",
            )
        if p_status == 200:
            try:
                p_obj = wire.strict_json(p_raw)
            except ValueError:
                raise CliError(
                    "unavailable",
                    "Invalid JSON from /pair/status.",
                    EXIT_UNAVAILABLE,
                    code="invalid_response",
                ) from None
            if isinstance(p_obj, dict) and p_obj.get("approved") is True:
                stdout.write(
                    _dump_json(
                        {
                            "ok": True,
                            "approved": True,
                            "device_id": expected_id,
                            "url": base_url,
                            "label": clean_label,
                        },
                        pretty=pretty,
                    )
                )
                return EXIT_OK
        elif p_status != 429:
            raise CliError(
                "unavailable",
                f"Pairing status failed (HTTP {p_status}).",
                EXIT_UNAVAILABLE,
                code="pair_status_failed",
            )

        wait_s = min(poll_interval_s, deadline - monotonic())
        if wait_s <= 0:
            raise CliError(
                "unavailable",
                "Timed out waiting for device approval.",
                EXIT_UNAVAILABLE,
                code="pairing_timeout",
            )
        sleep(wait_s)


def _handle_logout(
    argv: Sequence[str],
    opts: dict[str, Any],
    *,
    env: Mapping[str, str] | None,
    stdout: TextIO,
) -> int:
    pretty = bool(opts.get("pretty"))
    for tok in argv:
        if tok in ("-h", "--help"):
            stdout.write("Usage: licit logout [--pretty]\nDelete this device's key and config.\n")
            return EXIT_OK
        if tok == "--pretty":
            pretty = True
            continue
        raise CliError("invalid", f"Unknown logout option `{tok}`.", EXIT_INVALID)

    home = licit_home(env)
    key_file = _key_path(home)
    cfg_file = _config_path(home)
    removed = False
    for path in (key_file, cfg_file):
        try:
            path.unlink()
            removed = True
        except FileNotFoundError:
            pass
    stdout.write(_dump_json({"ok": True, "logged_out": True, "removed": removed}, pretty=pretty))
    return EXIT_OK


def main(
    argv: Sequence[str] | None = None,
    *,
    env: Mapping[str, str] | None = None,
    stdin_buffer: BinaryIO | None = None,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
    opener: Any = None,
    clock: Callable[[], float] = time.time,
    monotonic: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
) -> int:
    """Entry point for the `licit` CLI."""
    out = sys.stdout if stdout is None else stdout
    err = sys.stderr if stderr is None else stderr
    args = list(sys.argv[1:] if argv is None else argv)

    try:
        opts, rest = _parse_global_prefix(args)
        if opts["help"] or not rest:
            out.write(CLI_HELP)
            return EXIT_OK

        command = rest[0]
        cmd_args = rest[1:]

        if command == "login":
            return _handle_login(
                cmd_args,
                opts,
                env=env,
                stdout=out,
                stderr=err,
                opener=opener,
                clock=clock,
                monotonic=monotonic,
                sleep=sleep,
            )

        if command == "logout":
            return _handle_logout(cmd_args, opts, env=env, stdout=out)

        if command == "mcp":
            from . import bridge as bridge_mod

            return bridge_mod.main(
                cmd_args,
                env=env,
                url_override=opts["url"],
                timeout_s=float(opts["timeout"]),
                stdin_buffer=stdin_buffer,
                stdout=out,
                stderr=err,
                opener=opener,
                clock=clock,
                monotonic=monotonic,
            )

        client = load_client_from_home(
            env=env,
            url_override=opts["url"],
            timeout_s=float(opts["timeout"]),
            clock=clock,
            monotonic=monotonic,
            opener=opener,
        )
        pass_argv = _strip_passthrough_pretty(rest, opts)
        result = client.call_command(pass_argv)
        if set(result) == {"help"} and isinstance(result.get("help"), str):
            out.write(result["help"])
        else:
            out.write(_dump_json(result, pretty=bool(opts["pretty"])))
        return EXIT_OK
    except CliError as exc:
        err.write(_dump_json(exc.to_dict(), pretty=False))
        return exc.exit_code


if __name__ == "__main__":
    raise SystemExit(main())
