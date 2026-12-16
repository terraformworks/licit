"""Byte-for-byte proxy from the console's public port to loopback services.

Inferred · console backend builder, 16 Dec 2026. `/mcp` and `/pair/...` go to the
front, `/oauth/...` to the connect routes. Method, path, query, body,
content-type, `accept`, and every `licit-*` and `mcp-*` header pass unchanged.
"""

from __future__ import annotations

import http.client
from urllib.parse import urlsplit

MAX_BODY = 1024 * 1024
TIMEOUT_S = 60
_PASS_BACK = ("content-type", "location", "cache-control",
              # The upstream's own security headers (the OAuth callback page sets them).
              "content-security-policy", "x-frame-options", "x-content-type-options",
              "referrer-policy")


def target_for(cfg, path: str) -> str | None:
    if path == "/mcp" or path.startswith("/mcp/") or path == "/pair" or path.startswith("/pair/"):
        return cfg.front_url
    if path == "/oauth" or path.startswith("/oauth/"):
        return cfg.oauth_url
    return None


def forward_headers(headers) -> dict[str, str]:
    out: dict[str, str] = {}
    for name, value in headers.items():
        low = name.lower()
        if low in ("content-type", "accept") or low.startswith(("licit-", "mcp-")):
            if low in out:
                # A repeated header is passed as repeated so the front can refuse it.
                out[low] = out[low] + ", " + value
            else:
                out[low] = value
    return out


def forward(base_url: str, method: str, raw_path: str, headers, body: bytes):
    """Return `(status, [(name, value)], body)`; raises OSError if the upstream is down."""
    u = urlsplit(base_url)
    conn = http.client.HTTPConnection(u.hostname, u.port, timeout=TIMEOUT_S)
    try:
        hdrs = forward_headers(headers)
        if body or method in ("POST", "PUT", "PATCH"):
            hdrs["content-length"] = str(len(body))
        conn.request(method, raw_path, body=body if body else None, headers=hdrs)
        resp = conn.getresponse()
        data = resp.read()
        back = [
            (k, v) for k, v in resp.getheaders()
            if k.lower() in _PASS_BACK or k.lower().startswith(("licit-", "mcp-"))
        ]
        return resp.status, back, data
    finally:
        conn.close()
