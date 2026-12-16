"""The tool directory behind `GET /api/directory`.

Inferred · directory builder, 16 Dec 2026. Licit runs nothing of its own for this: the
person's own console asks the public official MCP Registry
(`registry.modelcontextprotocol.io`) and maps its reply for the page.

Rules kept here: one hard-coded host (never one from a request), https with the
system's certificate checks, no redirects followed (a 3xx is an error), a 6-second
deadline for the whole fetch, a 2 MiB reply cap, and a 10-minute in-memory cache of
good pages. The fetch is injectable so tests use a fake.
"""

from __future__ import annotations

import http.client
import json
import re
import ssl
import threading
import time
from collections.abc import Callable
from typing import Any
from urllib.parse import urlencode, urlsplit

REGISTRY_HOST = "registry.modelcontextprotocol.io"
SOURCE = REGISTRY_HOST
PAGE_SIZE = 30
TIMEOUT_S = 6.0
MAX_REPLY_BYTES = 2 * 1024 * 1024
CACHE_TTL_S = 600
CACHE_MAX = 256
MAX_QUERY = 200
MAX_CURSOR = 512

BUILTINS: tuple[dict[str, Any], ...] = (
    {"id": "builtin:github", "title": "GitHub",
     "description": "Issues, pull requests and repositories. Paste a GitHub key.",
     "kind": "builtin", "url": None, "headers": [], "suggested_name": "github"},
    {"id": "builtin:linear", "title": "Linear",
     "description": "Issues and projects for your team. Paste a Linear key.",
     "kind": "builtin", "url": None, "headers": [], "suggested_name": "linear"},
)

Fetch = Callable[[str], bytes]


class RegistryError(Exception):
    """The registry could not be reached or gave a reply we refuse. Carries no detail."""


def fetch_registry(path: str) -> bytes:
    """GET `https://registry.modelcontextprotocol.io<path>`. Raises `RegistryError`."""
    if not path.startswith("/v0/servers?"):
        raise RegistryError("bad path")
    deadline = time.monotonic() + TIMEOUT_S
    conn = http.client.HTTPSConnection(
        REGISTRY_HOST, 443, timeout=TIMEOUT_S, context=ssl.create_default_context()
    )
    try:
        conn.request("GET", path, headers={"Accept": "application/json",
                                           "User-Agent": "licit-console"})
        resp = conn.getresponse()
        if resp.status != 200:  # includes every redirect: never followed
            raise RegistryError("status")
        chunks: list[bytes] = []
        total = 0
        while True:
            if time.monotonic() > deadline:
                raise RegistryError("timeout")
            piece = resp.read(65536)
            if not piece:
                break
            total += len(piece)
            if total > MAX_REPLY_BYTES:
                raise RegistryError("too large")
            chunks.append(piece)
        return b"".join(chunks)
    except (OSError, http.client.HTTPException, ssl.SSLError):
        raise RegistryError("transport") from None
    finally:
        conn.close()


def _text(value: Any, limit: int) -> str:
    if not isinstance(value, str):
        return ""
    clean = " ".join("".join(c if c.isprintable() else " " for c in value).split())
    return clean[:limit]


def suggested_name(title: str, registry_name: str) -> str:
    base = title or registry_name.rsplit("/", 1)[-1]
    low = re.sub(r"[^a-z0-9]", "", base.lower())
    low = re.sub(r"^[0-9]+", "", low)[:20]
    return low or "tool"


def _https_url(value: Any) -> str | None:
    if not isinstance(value, str) or len(value) > 2048 or not value.startswith("https://"):
        return None
    if any(ord(c) <= 0x20 or ord(c) == 0x7F for c in value):
        return None
    try:
        parts = urlsplit(value)
    except ValueError:
        return None
    if not parts.hostname or parts.username or parts.password:
        return None
    return value


def map_server(entry: Any) -> dict[str, Any] | None:
    """One registry entry -> one page item, or None when it is unusable."""
    if not isinstance(entry, dict):
        return None
    server = entry.get("server")
    if not isinstance(server, dict):
        return None
    name = _text(server.get("name"), 200)
    if not name:
        return None
    title = _text(server.get("title"), 120) or name
    remotes = server.get("remotes") if isinstance(server.get("remotes"), list) else []
    chosen: dict[str, Any] | None = None
    chosen_url: str | None = None
    for want in ("streamable-http", "sse"):
        for r in remotes:
            if isinstance(r, dict) and r.get("type") == want:
                url = _https_url(r.get("url"))
                if url is not None:
                    chosen, chosen_url = r, url
                    break
        if chosen is not None:
            break
    headers: list[dict[str, Any]] = []
    if chosen is not None and isinstance(chosen.get("headers"), list):
        for h in chosen["headers"][:8]:
            if not isinstance(h, dict):
                continue
            h_name = _text(h.get("name"), 64)
            if not h_name:
                continue
            headers.append({"name": h_name, "description": _text(h.get("description"), 200),
                            "required": h.get("isRequired") is True,
                            "secret": h.get("isSecret") is True})
    host = None
    if chosen_url:
        try:
            host = urlsplit(chosen_url).hostname
        except ValueError:
            host = None
    return {
        "id": name,
        "title": title,
        "description": _text(server.get("description"), 300),
        "kind": "remote" if chosen is not None else "local",
        "url": chosen_url,
        "host": host,
        "official": is_official(name, host),
        "headers": headers,
        "suggested_name": suggested_name(title if title != name else "", name),
    }


def is_official(registry_name: str, host: str | None) -> bool:
    """True when the server's address belongs to the domain its registry namespace proves.

    The official registry only lets a publisher use a reverse-domain namespace (for example
    `io.elevenlabs/...`) after proving they own that domain. So a remote on
    `api.us.elevenlabs.io` listed as `io.elevenlabs/mcp` is the vendor's own server, while the
    same product listed by someone else (`io.github.someone/...`, or a proxy host) is not:
    a key given to that one goes to a third party.
    """
    if not host or "/" not in registry_name:
        return False
    ns = registry_name.split("/", 1)[0].lower()
    if ns.startswith("io.github.") or "." not in ns:
        return False
    domain = ".".join(reversed(ns.split(".")))
    host = host.lower().rstrip(".")
    return host == domain or host.endswith("." + domain)


def _registry_path(q: str, cursor: str | None) -> str:
    params = {"version": "latest", "limit": str(PAGE_SIZE)}
    if q:
        params["search"] = q
    if cursor:
        params["cursor"] = cursor
    return "/v0/servers?" + urlencode(params)


def parse_page(raw: bytes) -> tuple[list[dict[str, Any]], str | None]:
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise RegistryError("json") from None
    if not isinstance(doc, dict) or not isinstance(doc.get("servers"), list):
        raise RegistryError("shape")
    items = [m for m in (map_server(e) for e in doc["servers"][:100]) if m is not None]
    meta = doc.get("metadata") if isinstance(doc.get("metadata"), dict) else {}
    nxt = meta.get("nextCursor")
    if not isinstance(nxt, str) or not nxt or len(nxt) > MAX_CURSOR or not nxt.isprintable():
        nxt = None
    return items, nxt


class Directory:
    """Searches the registry with a small cache. Thread safe."""

    def __init__(self, fetch: Fetch | None = None, *, clock: Callable[[], float] = time.time) -> None:
        self._fetch = fetch or fetch_registry
        self._clock = clock
        self._lock = threading.Lock()
        self._cache: dict[tuple[str, str], tuple[float, list[dict[str, Any]], str | None]] = {}

    def page(self, q: str, cursor: str | None) -> tuple[list[dict[str, Any]], str | None]:
        """One registry page (cached 10 minutes). Raises `RegistryError`."""
        key = (q, cursor or "")
        now = self._clock()
        with self._lock:
            hit = self._cache.get(key)
            if hit is not None and now - hit[0] < CACHE_TTL_S:
                return [dict(i) for i in hit[1]], hit[2]
        try:
            raw = self._fetch(_registry_path(q, cursor))
        except RegistryError:
            raise
        except Exception:  # noqa: BLE001 - an injected fetch may raise anything
            raise RegistryError("fetch") from None
        if not isinstance(raw, (bytes, bytearray)) or len(raw) > MAX_REPLY_BYTES:
            raise RegistryError("too large")
        items, nxt = parse_page(bytes(raw))
        with self._lock:
            if len(self._cache) >= CACHE_MAX:
                for k in sorted(self._cache, key=lambda k: self._cache[k][0])[: CACHE_MAX // 4]:
                    self._cache.pop(k, None)
            self._cache[key] = (now, items, nxt)
        return [dict(i) for i in items], nxt

    def search(self, q: str, cursor: str | None) -> dict[str, Any]:
        """The `/api/directory` reply. Never raises for registry trouble."""
        first = not cursor
        builtins: list[dict[str, Any]] = []
        if first:
            low = q.lower()
            builtins = [dict(b) for b in BUILTINS
                        if not low or low in b["title"].lower() or low in b["id"]]
        try:
            items, nxt = self.page(q, cursor)
        except RegistryError:
            return {"items": builtins, "next": None, "source": SOURCE, "registry_error": True}
        return {"items": builtins + items, "next": nxt, "source": SOURCE}

    def find(self, registry_id: str) -> dict[str, Any] | None:
        """The registry entry named exactly `registry_id`, or None. Raises `RegistryError`."""
        cursor: str | None = None
        for _ in range(3):
            items, cursor = self.page(registry_id, cursor)
            for item in items:
                if item["id"] == registry_id:
                    return item
            if not cursor:
                break
        return None
