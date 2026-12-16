"""Stdio MCP bridge for `licit mcp`.

Inferred · Builder C2, 16 Dec 2026.

Speaks both the stateless July 2026 MCP protocol (`2026-07-28`) and the older
`initialize` handshake (`2024-11-05` through `2025-11-25`) over newline-delimited
JSON-RPC on stdio. Device-signs and forwards every call to the Licit front over
HTTP. Refuses identity-selecting keys in requests, and never writes anything
except protocol messages to stdout.
"""

from __future__ import annotations

import json
import sys
import time
from collections.abc import Callable, Mapping, Sequence
from typing import Any, BinaryIO, TextIO

from core.mcp import PROFILE_META_KEY, has_forbidden_key

from . import cli, door, howto, wire

JULY_VERSION = "2026-07-28"
VERSION_KEY = "io.modelcontextprotocol/protocolVersion"
CAPABILITIES_KEY = "io.modelcontextprotocol/clientCapabilities"
LEGACY_VERSIONS: tuple[str, ...] = ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")
STRUCTURED_CONTENT_VERSIONS: frozenset[str] = frozenset({"2025-11-25", "2025-06-18"})
SERVER_INFO: dict[str, str] = {"name": door.LICIT_TOOL_NAME, "version": "0.1.0"}
MAX_LINE = 64 * 1024

_UNAVAILABLE_OP_DATA: dict[str, str] = {
    "code": "unavailable_operation",
    "hint": "Not available to you. Run `licit tools` to list your commands.",
}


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


class LicitBridge:
    """Translates stdio MCP messages to device-signed HTTP calls to the Licit front."""

    def __init__(self, client: Any) -> None:
        if not callable(getattr(client, "post_mcp", None)):
            raise TypeError("client must provide post_mcp(payload)")
        self._client = client
        self._legacy_version = LEGACY_VERSIONS[0]

    def _is_july_envelope(self, obj: Mapping[str, Any]) -> bool:
        params = obj.get("params")
        if not isinstance(params, Mapping):
            return False
        meta = params.get("_meta")
        return isinstance(meta, Mapping) and VERSION_KEY in meta

    def _forward_to_front(self, rpc_id: Any, payload: Mapping[str, Any]) -> dict[str, Any] | None:
        try:
            status, raw = self._client.post_mcp(payload)
        except cli.CliError as exc:
            if exc.exit_code == cli.EXIT_INVALID:
                return _rpc_error(rpc_id, -32602, "Invalid params")
            if exc.exit_code in (cli.EXIT_NOT_SIGNED_IN, cli.EXIT_DENIED):
                return _rpc_error(rpc_id, -32602, "Unavailable operation", _UNAVAILABLE_OP_DATA)
            return _rpc_error(rpc_id, -32603, "Unavailable")
        except Exception:  # noqa: BLE001 - fail closed without leaking internals
            return _rpc_error(rpc_id, -32603, "Unavailable")

        if status == 202 and not raw.strip():
            return None
        if status in (401, 403):
            return _rpc_error(rpc_id, -32602, "Unavailable operation", _UNAVAILABLE_OP_DATA)
        if status == 429 and not raw.strip():
            return _rpc_error(rpc_id, -32029, "Rate limit exceeded")
        if not raw.strip():
            return _rpc_error(rpc_id, -32603, "Unavailable")

        try:
            reply = wire.strict_json(raw)
        except ValueError:
            return _rpc_error(rpc_id, -32603, "Unavailable")
        if not isinstance(reply, dict) or reply.get("jsonrpc") != "2.0":
            return _rpc_error(rpc_id, -32603, "Unavailable")
        return reply

    def _ensure_discover_fields(self, reply: dict[str, Any]) -> dict[str, Any]:
        res = reply.get("result")
        if not isinstance(res, dict):
            return reply
        out_res = dict(res)
        if not isinstance(out_res.get("instructions"), str) or not out_res["instructions"]:
            out_res["instructions"] = howto.CONNECT_INSTRUCTIONS
        meta = dict(out_res.get("_meta")) if isinstance(out_res.get("_meta"), dict) else {}
        info = meta.get("io.modelcontextprotocol/serverInfo")
        if isinstance(info, dict):
            info = {**info, "name": door.LICIT_TOOL_NAME}
        else:
            info = dict(SERVER_INFO)
        meta["io.modelcontextprotocol/serverInfo"] = info
        out_res["_meta"] = meta
        return {**reply, "result": out_res}

    def _handle_legacy_initialize(self, rpc_id: Any, params: Any) -> dict[str, Any]:
        if params is not None and not isinstance(params, dict):
            return _rpc_error(rpc_id, -32602, "Invalid params")

        requested = params.get("protocolVersion") if isinstance(params, dict) else None
        if isinstance(requested, str) and requested in LEGACY_VERSIONS:
            self._legacy_version = requested
        else:
            self._legacy_version = LEGACY_VERSIONS[0]

        discover_req = {
            "jsonrpc": "2.0",
            "id": rpc_id,
            "method": "server/discover",
            "params": {"_meta": {VERSION_KEY: JULY_VERSION, CAPABILITIES_KEY: {}}},
        }
        discover_reply = self._forward_to_front(rpc_id, discover_req)
        if discover_reply is None:
            return _rpc_error(rpc_id, -32603, "Unavailable")
        if "error" in discover_reply:
            return {**discover_reply, "id": rpc_id}

        res = discover_reply.get("result")
        instructions = howto.CONNECT_INSTRUCTIONS
        server_info = dict(SERVER_INFO)
        capabilities: dict[str, Any] = {"tools": {}}
        if isinstance(res, dict):
            if isinstance(res.get("instructions"), str) and res["instructions"]:
                instructions = res["instructions"]
            if isinstance(res.get("capabilities"), dict):
                capabilities = dict(res["capabilities"])
            meta = res.get("_meta")
            if isinstance(meta, dict) and isinstance(
                meta.get("io.modelcontextprotocol/serverInfo"), dict
            ):
                info = dict(meta["io.modelcontextprotocol/serverInfo"])
                info["name"] = door.LICIT_TOOL_NAME
                server_info = info

        return {
            "jsonrpc": "2.0",
            "id": rpc_id,
            "result": {
                "protocolVersion": self._legacy_version,
                "capabilities": capabilities,
                "serverInfo": server_info,
                "instructions": instructions,
            },
        }

    def _translate_legacy_request(
        self, rpc_id: Any, method: str, params: Any
    ) -> dict[str, Any] | None:
        meta: dict[str, Any] = {VERSION_KEY: JULY_VERSION, CAPABILITIES_KEY: {}}
        if method in ("ping", "tools/list"):
            if params is not None:
                if not isinstance(params, dict):
                    return None
                extra_keys = set(params) - {"_meta", "cursor"}
                if extra_keys:
                    return None
                req_meta = params.get("_meta")
                if req_meta is not None:
                    if not isinstance(req_meta, dict):
                        return None
                    profile = req_meta.get(PROFILE_META_KEY)
                    if profile in ("full", "compact"):
                        meta[PROFILE_META_KEY] = profile
            july_params: dict[str, Any] = {"_meta": meta}
        elif method == "tools/call":
            if not isinstance(params, dict):
                return None
            if set(params) - {"name", "arguments", "_meta"}:
                return None
            name = params.get("name")
            arguments = params.get("arguments")
            if arguments is None:
                arguments = {}
            if not isinstance(name, str) or not isinstance(arguments, dict):
                return None
            july_params = {"_meta": meta, "name": name, "arguments": arguments}
        else:
            return None

        return {"jsonrpc": "2.0", "id": rpc_id, "method": method, "params": july_params}

    def _format_legacy_reply(self, method: str, reply: dict[str, Any]) -> dict[str, Any]:
        if "result" not in reply or not isinstance(reply["result"], dict):
            return reply
        res = dict(reply["result"])
        res.pop("resultType", None)
        if method == "tools/list":
            res.pop("cacheScope", None)
            res.pop("ttlMs", None)
        elif method == "tools/call" and self._legacy_version not in STRUCTURED_CONTENT_VERSIONS:
            res.pop("structuredContent", None)
        return {"jsonrpc": "2.0", "id": reply.get("id"), "result": res}

    def handle_line(self, raw: bytes) -> dict[str, Any] | None:
        """Process one newline-delimited JSON-RPC message and return a reply dict or None."""
        if not isinstance(raw, (bytes, bytearray)) or len(raw) > MAX_LINE:
            return _rpc_error(None, -32600, "Invalid request")

        try:
            obj = wire.strict_json(bytes(raw))
        except ValueError:
            return _rpc_error(None, -32700, "Parse error")

        if not isinstance(obj, dict) or obj.get("jsonrpc") != "2.0":
            return _rpc_error(None, -32600, "Invalid request")

        method = obj.get("method")
        if "id" not in obj and isinstance(method, str) and method.startswith("notifications/"):
            return None

        rpc_id = obj.get("id")
        if (
            not isinstance(method, str)
            or type(rpc_id) not in (str, int)
            or set(obj) - {"jsonrpc", "id", "method", "params"}
        ):
            return _rpc_error(None, -32600, "Invalid request")
        if isinstance(rpc_id, int) and abs(rpc_id) > 2**53 - 1:
            return _rpc_error(None, -32600, "Invalid request")

        params = obj.get("params")
        # Refuse identity-selecting fields anywhere in params (both legacy and July 2026).
        if params is not None and has_forbidden_key(params):
            return _rpc_error(rpc_id, -32602, "Invalid params")

        # July 2026 stateless path.
        if self._is_july_envelope(obj) or method == "server/discover":
            reply = self._forward_to_front(rpc_id, obj)
            if reply is None:
                return None
            if method == "server/discover" and "result" in reply:
                return self._ensure_discover_fields(reply)
            return reply

        # Legacy MCP path.
        if method == "initialize":
            return self._handle_legacy_initialize(rpc_id, params)

        if method not in ("ping", "tools/list", "tools/call"):
            return _rpc_error(rpc_id, -32601, "Method not found")

        translated = self._translate_legacy_request(rpc_id, method, params)
        if translated is None:
            return _rpc_error(rpc_id, -32602, "Invalid params")

        raw_reply = self._forward_to_front(rpc_id, translated)
        if raw_reply is None:
            return None
        return self._format_legacy_reply(method, raw_reply)


def serve_stdio(bridge: LicitBridge, reader: BinaryIO, writer: TextIO) -> None:
    """Serve newline-delimited JSON-RPC over stdio. Never writes non-protocol text to `writer`."""
    while line := reader.readline(MAX_LINE + 1):
        if len(line) > MAX_LINE:
            while line and not line.endswith(b"\n"):
                line = reader.readline(MAX_LINE + 1)
            reply: dict[str, Any] | None = _rpc_error(None, -32600, "Invalid request")
        else:
            if not line.strip():
                continue
            reply = bridge.handle_line(line)
        if reply is not None:
            writer.write(json.dumps(reply, separators=(",", ":"), ensure_ascii=True) + "\n")
            writer.flush()


def main(
    argv: Sequence[str] | None = None,
    *,
    env: Mapping[str, str] | None = None,
    url_override: str | None = None,
    timeout_s: float = cli.DEFAULT_TIMEOUT_S,
    stdin_buffer: BinaryIO | None = None,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
    opener: Any = None,
    clock: Callable[[], float] = time.time,
    monotonic: Callable[[], float] = time.monotonic,
) -> int:
    """Run the `licit mcp` stdio server."""
    out = sys.stdout if stdout is None else stdout
    err = sys.stderr if stderr is None else stderr
    reader = sys.stdin.buffer if stdin_buffer is None else stdin_buffer
    tokens = list(sys.argv[1:] if argv is None else argv)

    url = url_override
    req_timeout = timeout_s
    idx = 0
    try:
        while idx < len(tokens):
            tok = tokens[idx]
            if tok in ("-h", "--help"):
                err.write("Usage: licit mcp [--url URL] [--timeout SEC]\n")
                return cli.EXIT_OK
            if tok == "--url" or tok.startswith("--url="):
                if tok == "--url":
                    if idx + 1 >= len(tokens):
                        raise cli.CliError("invalid", "--url requires a value.", cli.EXIT_INVALID)
                    url = tokens[idx + 1]
                    idx += 2
                else:
                    url = tok.split("=", 1)[1]
                    idx += 1
                continue
            if tok == "--timeout" or tok.startswith("--timeout="):
                if tok == "--timeout":
                    if idx + 1 >= len(tokens):
                        raise cli.CliError("invalid", "--timeout requires a value.", cli.EXIT_INVALID)
                    req_timeout = cli._parse_positive_float(tokens[idx + 1], "--timeout")
                    idx += 2
                else:
                    req_timeout = cli._parse_positive_float(tok.split("=", 1)[1], "--timeout")
                    idx += 1
                continue
            raise cli.CliError("invalid", f"Unknown option `{tok}` for `licit mcp`.", cli.EXIT_INVALID)

        client = cli.load_client_from_home(
            env=env,
            url_override=url,
            timeout_s=req_timeout,
            clock=clock,
            monotonic=monotonic,
            opener=opener,
        )
        serve_stdio(LicitBridge(client), reader, out)
        return cli.EXIT_OK
    except cli.CliError as exc:
        err.write(json.dumps(exc.to_dict(), separators=(",", ":")) + "\n")
        return exc.exit_code


if __name__ == "__main__":
    raise SystemExit(main())
