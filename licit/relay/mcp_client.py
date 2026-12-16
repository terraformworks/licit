"""Strict remote MCP client for Licit's relay.

Inferred · Builder E, 16 Dec 2026 (updated for fix round 1: M2, N1).
- Standard library only; no cryptography dependency.
- Speaks MCP 2026-07-28 stateless HTTP (JSON and SSE replies) with a narrow
  legacy `initialize` fallback for 2025-06-18 / 2025-03-26 servers.
- Enforces HTTPS (HTTP only on literal 127.0.0.1 when `allow_loopback_http=True`),
  positive IP allowlisting (blocking private, loopback, link-local, site-local,
  multicast, CGNAT, NAT64 and metadata ranges), single-resolution socket pinning,
  redirect refusal, response byte caps, and a single wall-clock deadline across
  connect, TLS handshake, response headers and body reads.
- Fetches bearer credentials at send time from a callable and never stores, logs
  or formats them into errors or `repr`.
"""

from __future__ import annotations

import base64
import http.client
import io
import ipaddress
import json
import re
import socket
import ssl
import time
import urllib.parse
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

MCP_VERSION = "2026-07-28"
LEGACY_VERSIONS: tuple[str, ...] = ("2025-06-18", "2025-03-26")
VERSION_META_KEY = "io.modelcontextprotocol/protocolVersion"
CAPABILITIES_META_KEY = "io.modelcontextprotocol/clientCapabilities"
SERVER_INFO_META_KEY = "io.modelcontextprotocol/serverInfo"

DEFAULT_TIMEOUT_S = 15.0
DEFAULT_MAX_RESPONSE_BYTES = 2 * 1024 * 1024
DEFAULT_MAX_PAGES = 20
DEFAULT_MAX_TOOLS = 500
_READ_CHUNK_BYTES = 4096

_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_BENCHMARK_NET = ipaddress.ip_network("198.18.0.0/15")
_NAT64_WELL_KNOWN = ipaddress.ip_network("64:ff9b::/96")
_NAT64_LOCAL = ipaddress.ip_network("64:ff9b:1::/48")
_SESSION_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_PRINTABLE_HEADER_RE = re.compile(r"^[\x21-\x7e]+$")

Resolver = Callable[[str, int], Sequence[str]]

# Request headers a key-in-header server may ask for. These names are Licit's own
# (or HTTP framing) and can never be set from a stored key.
RESERVED_HEADER_NAMES: frozenset[str] = frozenset(
    {
        "host", "content-type", "content-length", "transfer-encoding", "connection",
        "accept", "accept-encoding", "te", "upgrade", "keep-alive", "expect", "trailer",
        "proxy-authorization", "proxy-connection", "cookie",
        "mcp-protocol-version", "mcp-method", "mcp-name", "mcp-session-id",
    }
)
_KEY_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")
MAX_KEY_HEADERS = 8
MAX_KEY_HEADER_VALUE = 8192


def check_key_headers(headers: Any) -> dict[str, str]:
    """Validate `{name: value}` for a key-in-header server. Raises `ValueError` (no values in text).

    Names: 1-64 letters, digits, `-` or `_`, not one of `RESERVED_HEADER_NAMES`, unique
    ignoring case. Values: 1-8192 printable ASCII characters (spaces allowed inside).
    """
    if not isinstance(headers, Mapping) or not (1 <= len(headers) <= MAX_KEY_HEADERS):
        raise ValueError("bad_headers")
    out: dict[str, str] = {}
    seen: set[str] = set()
    for name, value in headers.items():
        if not isinstance(name, str) or _KEY_HEADER_NAME_RE.fullmatch(name) is None:
            raise ValueError("bad_header_name")
        low = name.lower()
        if low in RESERVED_HEADER_NAMES or low.startswith("mcp-") or low in seen:
            raise ValueError("bad_header_name")
        if (
            not isinstance(value, str)
            or not value.strip()
            or len(value) > MAX_KEY_HEADER_VALUE
            or any(not (0x20 <= ord(c) <= 0x7E) for c in value)
        ):
            raise ValueError("bad_header_value")
        seen.add(low)
        out[name] = value.strip()
    return out


class McpError(Exception):
    """Sanitized remote MCP failure. Carries no secret, header or raw payload."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason

    def __repr__(self) -> str:
        return f"{self.__class__.__name__}({self.reason!r})"


class AddressError(McpError):
    """Target URL or resolved IP address violated relay network rules."""


class RedirectError(McpError):
    """Remote server sent an HTTP redirect, which the relay refuses."""


class UnsupportedServerError(McpError):
    """Remote server does not support MCP 2026-07-28 or a safe legacy version."""


class AuthRequiredError(McpError):
    """Remote server answered 401 (or 403 invalid_token) requiring OAuth."""

    def __init__(self, *, status: int = 401, www_authenticate: str = "") -> None:
        super().__init__("authentication_required")
        self.status = status
        self.challenge = parse_bearer_challenge(www_authenticate)


# ------------------------------------------------------------ JSON & headers


def canonical_json(obj: Any) -> bytes:
    """Deterministic ASCII JSON used for pinning and size checks."""
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    ).encode("ascii")


def _unique_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("duplicate_json_key")
        out[key] = value
    return out


def _no_constants(_: str) -> Any:
    raise ValueError("non_finite_json_number")


def strict_json_loads(raw: bytes | str) -> Any:
    """Parse JSON while rejecting duplicate object keys and NaN/Infinity."""
    try:
        return json.loads(raw, object_pairs_hook=_unique_pairs, parse_constant=_no_constants)
    except (UnicodeError, RecursionError, ValueError) as exc:
        raise ValueError("invalid_json") from exc


def encode_mcp_name_header(name: str) -> str:
    """Encode `Mcp-Name` per MCP 2026-07-28 HTTP header mirroring."""
    if not isinstance(name, str) or not name or "\r" in name or "\n" in name:
        raise McpError("invalid_tool_name")
    if _PRINTABLE_HEADER_RE.fullmatch(name) and not (
        name.startswith("=?base64?") and name.endswith("?=")
    ):
        return name
    b64 = base64.b64encode(name.encode("utf-8")).decode("ascii")
    return f"=?base64?{b64}?="


def parse_bearer_challenge(header_value: str | None) -> dict[str, str]:
    """Extract `resource_metadata`, `scope` and `error` from a Bearer challenge."""
    if not isinstance(header_value, str) or not header_value.strip():
        return {}
    trimmed = header_value.strip()
    match = re.search(r"(?i)\bbearer\b\s*(.*)", trimmed)
    if match is None:
        return {}
    params_text = match.group(1)
    out: dict[str, str] = {}
    for param_match in re.finditer(
        r'([A-Za-z_][A-Za-z0-9_-]*)\s*=\s*(?:"([^"\\]*(?:\\.[^"\\]*)*)"|([^\s,]+))',
        params_text,
    ):
        key = param_match.group(1).lower()
        if key not in ("resource_metadata", "scope", "error"):
            continue
        raw_val = (
            param_match.group(2) if param_match.group(2) is not None else param_match.group(3)
        )
        if raw_val is None:
            continue
        val = re.sub(r"\\(.)", r"\1", raw_val)
        if "\r" in val or "\n" in val or "\x00" in val or len(val) > 2048:
            continue
        out[key] = val
    return out


# --------------------------------------------------------- URL & IP checking


@dataclass(frozen=True)
class CheckedEndpoint:
    url: str
    scheme: str
    host: str
    port: int
    path_and_query: str
    addresses: tuple[str, ...]


def canonical_resource_url(url: str, *, allow_loopback_http: bool = False) -> str:
    """Validate and normalize an MCP resource URL (no query, userinfo or fragment)."""
    parsed = validate_endpoint_url(
        url,
        allow_loopback_http=allow_loopback_http,
        allow_query=False,
    )
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    default_port = 443 if scheme == "https" else 80
    port = parsed.port
    netloc = f"[{host}]" if ":" in host else host
    if port is not None and port != default_port:
        netloc = f"{netloc}:{port}"
    path = parsed.path or "/"
    if path != "/" and path.endswith("/"):
        path = path.rstrip("/")
    return urllib.parse.urlunsplit((scheme, netloc, path, "", ""))


def validate_endpoint_url(
    url: str,
    *,
    allow_loopback_http: bool = False,
    allow_query: bool = True,
) -> urllib.parse.SplitResult:
    """Validate URL syntax, scheme, absence of userinfo/fragment and safe host."""
    if not isinstance(url, str) or not url or len(url) > 2048:
        raise AddressError("invalid_url")
    if any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in url):
        raise AddressError("control_char_in_url")
    parsed = urllib.parse.urlsplit(url)
    scheme = parsed.scheme.lower()
    host = parsed.hostname
    if not host:
        raise AddressError("missing_host")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise AddressError("userinfo_forbidden")
    if parsed.fragment:
        raise AddressError("fragment_forbidden")
    if not allow_query and parsed.query:
        raise AddressError("query_forbidden")
    try:
        port = parsed.port
    except ValueError:
        raise AddressError("invalid_port") from None
    if port is not None and not (1 <= port <= 65535):
        raise AddressError("invalid_port")

    if scheme == "https":
        pass
    elif scheme == "http":
        if not (allow_loopback_http and host == "127.0.0.1"):
            raise AddressError("https_required")
    else:
        raise AddressError("https_required")
    return parsed


def _is_allowed_ip(
    addr: ipaddress.IPv4Address | ipaddress.IPv6Address,
    *,
    allow_loopback: bool,
) -> bool:
    """Positive IP allowlist (F-08, N1): global unicast only, unwrapping embedded IPv4."""
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped is not None:
            return _is_allowed_ip(addr.ipv4_mapped, allow_loopback=False)
        if addr in _NAT64_WELL_KNOWN or addr in _NAT64_LOCAL:
            return False
        if addr.is_site_local:
            return False
        if addr.sixtofour is not None:
            if not _is_allowed_ip(addr.sixtofour, allow_loopback=False):
                return False
        if addr.teredo is not None:
            server_ip, client_ip = addr.teredo
            if not _is_allowed_ip(server_ip, allow_loopback=False) or not _is_allowed_ip(
                client_ip, allow_loopback=False
            ):
                return False

    if allow_loopback and addr == ipaddress.IPv4Address("127.0.0.1"):
        return True

    if isinstance(addr, ipaddress.IPv4Address):
        if addr in _CGNAT_NET or addr in _BENCHMARK_NET:
            return False

    return bool(
        addr.is_global
        and not addr.is_multicast
        and not addr.is_reserved
        and not addr.is_private
        and not addr.is_loopback
        and not addr.is_link_local
        and not addr.is_unspecified
        and not getattr(addr, "is_site_local", False)
    )


def _default_resolve(host: str, port: int) -> list[str]:
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError:
        raise AddressError("dns_resolution_failed") from None
    addrs: list[str] = []
    for info in infos:
        sockaddr = info[4]
        if isinstance(sockaddr, tuple) and sockaddr:
            ip_text = str(sockaddr[0]).split("%", 1)[0]
            if ip_text not in addrs:
                addrs.append(ip_text)
    return addrs


def resolve_and_check_url(
    url: str,
    *,
    allow_loopback_http: bool = False,
    allow_query: bool = True,
    resolver: Resolver | None = None,
) -> CheckedEndpoint:
    """Resolve `url` and verify every returned IP address is safe to dial."""
    parsed = validate_endpoint_url(
        url,
        allow_loopback_http=allow_loopback_http,
        allow_query=allow_query,
    )
    scheme = parsed.scheme.lower()
    host = parsed.hostname or ""
    port = parsed.port or (443 if scheme == "https" else 80)
    allow_this_loopback = bool(allow_loopback_http and host == "127.0.0.1")

    raw_ips: Sequence[str]
    try:
        literal = ipaddress.ip_address(host.split("%", 1)[0])
        if "%" in host:
            raise AddressError("zone_id_forbidden")
        raw_ips = [str(literal)]
    except ValueError:
        resolve_fn = resolver or _default_resolve
        try:
            raw_ips = list(resolve_fn(host, port))
        except AddressError:
            raise
        except Exception:
            raise AddressError("dns_resolution_failed") from None

    if not raw_ips:
        raise AddressError("dns_resolution_empty")

    checked: list[str] = []
    for item in raw_ips:
        if not isinstance(item, str):
            raise AddressError("invalid_resolved_ip")
        try:
            ip_obj = ipaddress.ip_address(item.split("%", 1)[0])
        except ValueError:
            raise AddressError("invalid_resolved_ip") from None
        if not _is_allowed_ip(ip_obj, allow_loopback=allow_this_loopback):
            raise AddressError("forbidden_ip_address")
        ip_norm = str(ip_obj)
        if ip_norm not in checked:
            checked.append(ip_norm)

    path = parsed.path or "/"
    path_and_query = f"{path}?{parsed.query}" if parsed.query else path
    return CheckedEndpoint(
        url=url,
        scheme=scheme,
        host=host,
        port=port,
        path_and_query=path_and_query,
        addresses=tuple(checked),
    )


# ----------------------------------------- Pinned + wall-clock HTTP transport


def _remaining_time(deadline: float) -> float:
    rem = deadline - time.monotonic()
    if rem <= 0:
        raise TimeoutError("request_deadline_exceeded")
    return rem


class _DeadlineRawIO(io.RawIOBase):
    """Socket reader enforcing a single wall-clock `deadline` on every read (M2)."""

    def __init__(self, sock: Any, backing_fp: Any, deadline: float) -> None:
        super().__init__()
        self._sock = sock
        self._backing_fp = backing_fp
        self._raw = getattr(backing_fp, "raw", backing_fp)
        self._deadline = deadline

    def readable(self) -> bool:
        return True

    def readinto(self, b: Any) -> int | None:
        if self.closed:
            raise ValueError("I/O operation on closed stream")
        while True:
            rem = _remaining_time(self._deadline)
            if hasattr(self._sock, "settimeout"):
                self._sock.settimeout(rem)
            try:
                res = self._raw.readinto(b)
                return None if res is None else int(res)
            except InterruptedError:
                continue

    def close(self) -> None:
        if not self.closed:
            try:
                self._backing_fp.close()
            finally:
                super().close()


def _make_deadline_response_class(deadline: float) -> type[http.client.HTTPResponse]:
    class _DeadlineHTTPResponse(http.client.HTTPResponse):
        def __init__(self, sock: Any, *args: Any, **kwargs: Any) -> None:
            super().__init__(sock, *args, **kwargs)
            orig_fp = self.fp
            self.fp = io.BufferedReader(
                _DeadlineRawIO(sock, orig_fp, deadline), _READ_CHUNK_BYTES
            )

    return _DeadlineHTTPResponse


class _PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, host: str, port: int, *, pinned_ip: str, deadline: float) -> None:
        super().__init__(host, port, timeout=_remaining_time(deadline))
        self._pinned_ip = pinned_ip
        self._deadline = deadline
        self.response_class = _make_deadline_response_class(deadline)

    def connect(self) -> None:
        self.sock = socket.create_connection(
            (self._pinned_ip, self.port), _remaining_time(self._deadline)
        )


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(
        self,
        host: str,
        port: int,
        *,
        pinned_ip: str,
        deadline: float,
        context: ssl.SSLContext,
    ) -> None:
        super().__init__(host, port, timeout=_remaining_time(deadline), context=context)
        self._pinned_ip = pinned_ip
        self._deadline = deadline
        self._tls_context = context
        self.response_class = _make_deadline_response_class(deadline)

    def connect(self) -> None:
        raw_sock = socket.create_connection(
            (self._pinned_ip, self.port), _remaining_time(self._deadline)
        )
        try:
            if hasattr(raw_sock, "settimeout"):
                raw_sock.settimeout(_remaining_time(self._deadline))
            self.sock = self._tls_context.wrap_socket(raw_sock, server_hostname=self.host)
        except Exception:
            raw_sock.close()
            raise


@dataclass(frozen=True)
class RawHttpResponse:
    status: int
    headers: dict[str, str]
    body: bytes


def send_checked_http(
    url: str,
    *,
    method: str = "GET",
    headers: Mapping[str, str] | None = None,
    body: bytes | None = None,
    authorization: str | None = None,
    timeout: float = DEFAULT_TIMEOUT_S,
    max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
    allow_loopback_http: bool = False,
    allow_query: bool = True,
    resolver: Resolver | None = None,
) -> RawHttpResponse:
    """Dial the checked IP directly, refuse any 3xx redirect, and bound time and bytes."""
    if not isinstance(timeout, (int, float)) or isinstance(timeout, bool) or timeout <= 0:
        raise ValueError("timeout must be a positive number")
    if type(max_response_bytes) is not int or max_response_bytes <= 0:
        raise ValueError("max_response_bytes must be a positive integer")

    deadline = time.monotonic() + float(timeout)
    endpoint = resolve_and_check_url(
        url,
        allow_loopback_http=allow_loopback_http,
        allow_query=allow_query,
        resolver=resolver,
    )
    pinned_ip = endpoint.addresses[0]

    host_header = f"[{endpoint.host}]" if ":" in endpoint.host else endpoint.host
    default_port = 443 if endpoint.scheme == "https" else 80
    if endpoint.port != default_port:
        host_header = f"{host_header}:{endpoint.port}"

    req_headers: dict[str, str] = {"Host": host_header, "Connection": "close"}
    if headers:
        for k, v in headers.items():
            if "\r" in k or "\n" in k or "\r" in v or "\n" in v:
                raise McpError("invalid_header")
            req_headers[k] = v
    if authorization is not None:
        if "\r" in authorization or "\n" in authorization:
            raise McpError("invalid_authorization")
        req_headers["Authorization"] = authorization

    conn: http.client.HTTPConnection | None = None
    resp: http.client.HTTPResponse | None = None
    try:
        if endpoint.scheme == "https":
            ctx = ssl.create_default_context()
            conn = _PinnedHTTPSConnection(
                endpoint.host,
                endpoint.port,
                pinned_ip=pinned_ip,
                deadline=deadline,
                context=ctx,
            )
        else:
            conn = _PinnedHTTPConnection(
                endpoint.host,
                endpoint.port,
                pinned_ip=pinned_ip,
                deadline=deadline,
            )

        conn.connect()
        if conn.sock is not None and hasattr(conn.sock, "settimeout"):
            conn.sock.settimeout(_remaining_time(deadline))
        conn.request(method.upper(), endpoint.path_and_query, body=body, headers=req_headers)
        del authorization
        del req_headers

        if conn.sock is not None and hasattr(conn.sock, "settimeout"):
            conn.sock.settimeout(_remaining_time(deadline))
        resp = conn.getresponse()
        status = int(resp.status)
        if 300 <= status < 400:
            raise RedirectError("redirect_refused")

        lower_headers: dict[str, str] = {}
        for k, v in resp.getheaders():
            lk = k.lower()
            if lk in lower_headers:
                lower_headers[lk] = f"{lower_headers[lk]}, {v}"
            else:
                lower_headers[lk] = v

        chunks: list[bytes] = []
        total = 0
        while True:
            _ = _remaining_time(deadline)
            piece = (
                resp.read1(_READ_CHUNK_BYTES)
                if hasattr(resp, "read1")
                else resp.read(_READ_CHUNK_BYTES)
            )
            if not piece:
                break
            total += len(piece)
            if total > max_response_bytes:
                raise McpError("response_too_large")
            chunks.append(piece)

        return RawHttpResponse(status=status, headers=lower_headers, body=b"".join(chunks))
    except McpError:
        raise
    except TimeoutError:
        raise McpError("response_timeout") from None
    except (http.client.HTTPException, ssl.SSLError, OSError):
        raise McpError("transport_failed") from None
    finally:
        if resp is not None:
            try:
                resp.close()
            except OSError:
                pass
        if conn is not None:
            try:
                conn.close()
            except OSError:
                pass


# --------------------------------------------------------------- SSE parsing


def parse_sse_jsonrpc(raw: bytes, *, expected_id: int | str) -> dict[str, Any]:
    """Extract the JSON-RPC response for `expected_id` from an SSE stream."""
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise McpError("invalid_sse_encoding") from None

    data_lines: list[str] = []
    matched: dict[str, Any] | None = None

    def _flush_event() -> None:
        nonlocal matched
        if not data_lines:
            return
        joined = "\n".join(data_lines).strip()
        data_lines.clear()
        if not joined:
            return
        try:
            obj = strict_json_loads(joined)
        except ValueError:
            raise McpError("invalid_sse_json") from None
        if isinstance(obj, dict) and obj.get("id") == expected_id and (
            "result" in obj or "error" in obj
        ):
            matched = obj

    for line in re.split(r"\r\n|\r|\n", text):
        if line == "":
            _flush_event()
            continue
        if line.startswith(":"):
            continue
        if ":" in line:
            field, val = line.split(":", 1)
            if val.startswith(" "):
                val = val[1:]
        else:
            field, val = line, ""
        if field == "data":
            data_lines.append(val)
    _flush_event()

    if matched is None:
        raise McpError("missing_sse_response")
    return matched


# ----------------------------------------------------------------- McpClient


class McpClient:
    """Small, strict client for a remote MCP server."""

    def __init__(
        self,
        url: str,
        *,
        credential: Callable[[], str | None] | None = None,
        timeout: float = DEFAULT_TIMEOUT_S,
        max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
        max_pages: int = DEFAULT_MAX_PAGES,
        max_tools: int = DEFAULT_MAX_TOOLS,
        allow_loopback_http: bool = False,
        resolver: Resolver | None = None,
        key_headers: Callable[[], Mapping[str, str]] | None = None,
    ) -> None:
        if not isinstance(timeout, (int, float)) or isinstance(timeout, bool) or timeout <= 0:
            raise ValueError("timeout must be a positive number")
        if type(max_response_bytes) is not int or max_response_bytes <= 0:
            raise ValueError("max_response_bytes must be a positive integer")
        if type(max_pages) is not int or max_pages <= 0:
            raise ValueError("max_pages must be a positive integer")
        if type(max_tools) is not int or max_tools <= 0:
            raise ValueError("max_tools must be a positive integer")
        if credential is not None and not callable(credential):
            raise TypeError("credential must be callable or None")
        if key_headers is not None and not callable(key_headers):
            raise TypeError("key_headers must be callable or None")
        if credential is not None and key_headers is not None:
            raise ValueError("use a bearer credential or key headers, not both")

        self._url = canonical_resource_url(url, allow_loopback_http=allow_loopback_http)
        self._credential = credential
        self._key_headers = key_headers
        self._timeout = float(timeout)
        self._max_response_bytes = max_response_bytes
        self._max_pages = max_pages
        self._max_tools = max_tools
        self._allow_loopback_http = bool(allow_loopback_http)
        self._resolver = resolver
        self._next_id = 1
        self._legacy_version: str | None = None
        self._legacy_session_id: str | None = None

    @property
    def url(self) -> str:
        return self._url

    def __repr__(self) -> str:
        return f"McpClient(url={self._url!r})"

    def _bearer_header(self) -> str | None:
        if self._credential is None:
            return None
        val = self._credential()
        if val is None:
            return None
        if not isinstance(val, str) or not val.strip() or "\r" in val or "\n" in val:
            raise McpError("missing_credential")
        return f"Bearer {val.strip()}"

    def _rpc_post(
        self,
        method: str,
        params: dict[str, Any] | None,
        *,
        protocol_version: str,
        is_notification: bool = False,
        tool_name_header: str | None = None,
    ) -> tuple[dict[str, Any] | None, dict[str, str]]:
        headers: dict[str, str] = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "MCP-Protocol-Version": protocol_version,
            "Mcp-Method": method,
        }
        if tool_name_header is not None:
            headers["Mcp-Name"] = encode_mcp_name_header(tool_name_header)
        if self._legacy_session_id is not None:
            headers["Mcp-Session-Id"] = self._legacy_session_id
        if self._key_headers is not None:
            try:
                extra = check_key_headers(self._key_headers())
            except ValueError:
                raise McpError("missing_credential") from None
            headers.update(extra)
            del extra

        rpc_id: int | None = None
        payload: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if not is_notification:
            rpc_id = self._next_id
            self._next_id += 1
            payload["id"] = rpc_id
        if params is not None:
            payload["params"] = params

        raw_body = canonical_json(payload)
        resp = send_checked_http(
            self._url,
            method="POST",
            headers=headers,
            body=raw_body,
            authorization=self._bearer_header(),
            timeout=self._timeout,
            max_response_bytes=self._max_response_bytes,
            allow_loopback_http=self._allow_loopback_http,
            allow_query=False,
            resolver=self._resolver,
        )

        www_auth = resp.headers.get("www-authenticate", "")
        if resp.status == 401 or (
            resp.status == 403
            and parse_bearer_challenge(www_auth).get("error") == "invalid_token"
        ):
            raise AuthRequiredError(status=resp.status, www_authenticate=www_auth)

        if is_notification:
            if resp.status in (200, 202, 204):
                return None, resp.headers
            raise McpError("notification_rejected")

        if resp.status != 200:
            if resp.status in (400, 404, 406) and resp.body:
                try:
                    err_obj = strict_json_loads(resp.body)
                    if isinstance(err_obj, dict) and "error" in err_obj:
                        return err_obj, resp.headers
                except ValueError:
                    pass
            raise McpError(f"http_{resp.status}")

        ctype = resp.headers.get("content-type", "").split(";", 1)[0].strip().lower()
        assert rpc_id is not None
        if ctype == "text/event-stream":
            parsed = parse_sse_jsonrpc(resp.body, expected_id=rpc_id)
        elif ctype in ("application/json", ""):
            try:
                parsed = strict_json_loads(resp.body)
            except ValueError:
                raise McpError("invalid_json_response") from None
            if not isinstance(parsed, dict) or parsed.get("id") != rpc_id:
                raise McpError("invalid_rpc_envelope")
        else:
            raise McpError("unexpected_content_type")
        return parsed, resp.headers

    @staticmethod
    def _is_version_rejection(error_obj: Any, *, method: str) -> bool:
        if not isinstance(error_obj, Mapping):
            return False
        code = error_obj.get("code")
        if code == -32022:
            return True
        if method == "server/discover" and code in (-32601, -32600, -32602):
            return True
        msg = str(error_obj.get("message", "")).lower()
        if code in (-32600, -32602, -32000) and (
            "version" in msg
            or "not initialized" in msg
            or "initialize" in msg
            or "session" in msg
        ):
            return True
        return False

    def _legacy_handshake(self) -> dict[str, Any]:
        init_params = {
            "protocolVersion": LEGACY_VERSIONS[0],
            "capabilities": {},
            "clientInfo": {"name": "licit", "version": "0.1.0"},
        }
        parsed, headers = self._rpc_post(
            "initialize",
            init_params,
            protocol_version=LEGACY_VERSIONS[0],
        )
        if not isinstance(parsed, dict) or "error" in parsed:
            raise UnsupportedServerError("unsupported_server")
        result = parsed.get("result")
        if not isinstance(result, dict):
            raise UnsupportedServerError("unsupported_server")
        negotiated = result.get("protocolVersion")
        if not isinstance(negotiated, str) or negotiated not in LEGACY_VERSIONS:
            raise UnsupportedServerError("unsupported_server")

        sess = headers.get("mcp-session-id")
        if sess is not None:
            sess = sess.strip()
            if not _SESSION_ID_RE.fullmatch(sess):
                raise McpError("invalid_session_id")
            self._legacy_session_id = sess
        self._legacy_version = negotiated

        self._rpc_post(
            "notifications/initialized",
            None,
            protocol_version=negotiated,
            is_notification=True,
        )
        return result

    def _call_rpc(
        self,
        method: str,
        params: dict[str, Any] | None = None,
        *,
        tool_name_header: str | None = None,
    ) -> dict[str, Any]:
        if self._legacy_version is None:
            v_params = {
                "_meta": {
                    VERSION_META_KEY: MCP_VERSION,
                    CAPABILITIES_META_KEY: {},
                },
                **(params or {}),
            }
            parsed, _ = self._rpc_post(
                method,
                v_params,
                protocol_version=MCP_VERSION,
                tool_name_header=tool_name_header,
            )
            assert isinstance(parsed, dict)
            if "error" in parsed:
                if self._is_version_rejection(parsed["error"], method=method):
                    init_res = self._legacy_handshake()
                    if method == "server/discover":
                        return init_res
                else:
                    raise McpError("rpc_error")
            else:
                res = parsed.get("result")
                if not isinstance(res, dict):
                    raise McpError("invalid_rpc_result")
                return res

        assert self._legacy_version is not None
        legacy_params = dict(params) if params else {}
        parsed, _ = self._rpc_post(
            method,
            legacy_params or None,
            protocol_version=self._legacy_version,
            tool_name_header=tool_name_header,
        )
        assert isinstance(parsed, dict)
        if "error" in parsed:
            raise McpError("rpc_error")
        res = parsed.get("result")
        if not isinstance(res, dict):
            raise McpError("invalid_rpc_result")
        return res

    def discover(self) -> dict[str, Any]:
        """Run `server/discover` (or legacy `initialize` fallback) and return metadata."""
        res = self._call_rpc("server/discover")
        out: dict[str, Any] = {
            "protocolVersion": self._legacy_version or MCP_VERSION,
            "capabilities": res.get("capabilities")
            if isinstance(res.get("capabilities"), dict)
            else {},
        }
        instructions = res.get("instructions")
        if isinstance(instructions, str):
            out["instructions"] = instructions[:4096]
        meta = res.get("_meta")
        if isinstance(meta, Mapping) and isinstance(meta.get(SERVER_INFO_META_KEY), dict):
            out["serverInfo"] = dict(meta[SERVER_INFO_META_KEY])
        elif isinstance(res.get("serverInfo"), dict):
            out["serverInfo"] = dict(res["serverInfo"])
        return out

    def list_tools(self) -> list[dict[str, Any]]:
        """List all tools, following `nextCursor` within `max_pages` and `max_tools`."""
        tools: list[dict[str, Any]] = []
        seen_cursors: set[str] = set()
        cursor: str | None = None

        for _ in range(self._max_pages):
            params: dict[str, Any] = {}
            if cursor is not None:
                params["cursor"] = cursor
            res = self._call_rpc("tools/list", params)
            batch = res.get("tools")
            if not isinstance(batch, list):
                raise McpError("invalid_tools_list")
            for item in batch:
                if not isinstance(item, dict) or not isinstance(item.get("name"), str):
                    raise McpError("invalid_tool_entry")
                tools.append(item)
                if len(tools) > self._max_tools:
                    raise McpError("too_many_tools")

            next_cursor = res.get("nextCursor")
            if next_cursor is None or next_cursor == "":
                return tools
            if not isinstance(next_cursor, str) or len(next_cursor) > 1024:
                raise McpError("invalid_cursor")
            if next_cursor in seen_cursors:
                raise McpError("cursor_loop")
            seen_cursors.add(next_cursor)
            cursor = next_cursor

        raise McpError("too_many_tool_pages")

    def call_tool(self, name: str, arguments: Mapping[str, Any]) -> dict[str, Any]:
        """Call one remote tool by name with a validated arguments dict."""
        if not isinstance(name, str) or not name:
            raise McpError("invalid_tool_name")
        if not isinstance(arguments, Mapping):
            raise McpError("invalid_tool_arguments")
        res = self._call_rpc(
            "tools/call",
            {"name": name, "arguments": dict(arguments)},
            tool_name_header=name,
        )
        content = res.get("content")
        if content is not None and not isinstance(content, list):
            raise McpError("invalid_tool_content")
        out: dict[str, Any] = {
            "content": content if isinstance(content, list) else [],
            "isError": bool(res.get("isError") is True),
        }
        if "structuredContent" in res:
            out["structuredContent"] = res["structuredContent"]
        return out
