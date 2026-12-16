"""Pinned list of official vendor MCP servers and verified Registry lookup.

Inferred · Builder E, 16 Dec 2026.
- `vendors.json` ships inside the package and is pinned by its SHA-256 digest
  (`VENDORS_SHA256`) on every load. A real cryptographic signature comes later
  with signed releases (`licit/README.md` decision L-8).
- `find` checks the pinned list first (by name, domain or canonical MCP URL),
  then accepts an explicit `https://` URL as an unlisted server, or queries the
  MCP Registry via an injected `fetch` callable ONLY when the caller gives an
  explicit vendor domain whose reverse-DNS namespace (`<tld>.<domain>/*`, never
  `io.github.*` or a shared hosting domain) and remote `https://` host both
  belong to that domain. Bare brand words not in `vendors.json` return `None`
  because a bare word cannot safely prove which TLD a vendor owns.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import re
import urllib.parse
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from licit.ports import valid_connection_name

from .mcp_client import (
    AddressError,
    canonical_resource_url,
    strict_json_loads,
)

VENDORS_SHA256 = "da63a16c3d2a5b2d614aef260b973fc2d86a2d8953e936d3bcde92a4ea0f918f"
VENDORS_FILE = Path(__file__).with_name("vendors.json")
REGISTRY_SEARCH_URL = "https://registry.modelcontextprotocol.io/v0.1/servers"
OFFICIAL_REGISTRY_META_KEY = "io.modelcontextprotocol.registry/official"

_DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")

# Multi-tenant domains where subdomain or reverse-DNS ownership does not
# identify a single vendor organization.
_MULTI_TENANT_DOMAINS: frozenset[str] = frozenset(
    {
        "github.io",
        "gitlab.io",
        "bitbucket.io",
        "vercel.app",
        "netlify.app",
        "pages.dev",
        "workers.dev",
        "herokuapp.com",
        "fly.dev",
        "onrender.com",
        "railway.app",
        "appspot.com",
        "azurewebsites.net",
        "cloudfront.net",
        "amazonaws.com",
        "ngrok.io",
        "ngrok-free.app",
        "trycloudflare.com",
    }
)

RegistryFetch = Callable[[str], bytes | str | Mapping[str, Any]]


class VendorIntegrityError(RuntimeError):
    """`vendors.json` failed its pinned SHA-256 check or schema check."""


@dataclass(frozen=True)
class Vendor:
    name: str
    domain: str
    mcp_url: str
    listed: bool
    source: str = "list"  # "list", "registry" or "url"

    def __post_init__(self) -> None:
        if not valid_connection_name(self.name):
            raise ValueError(f"invalid vendor name: {self.name!r}")
        if not isinstance(self.domain, str) or not self.domain:
            raise ValueError("vendor domain must be non-empty")
        if not isinstance(self.mcp_url, str) or not self.mcp_url:
            raise ValueError("vendor mcp_url must be non-empty")
        if self.source not in ("list", "registry", "url"):
            raise ValueError(f"unknown vendor source: {self.source!r}")


def is_valid_domain(candidate: str) -> bool:
    """True when `candidate` is a multi-label DNS domain (not an IP literal)."""
    if not isinstance(candidate, str):
        return False
    low = candidate.strip().lower().rstrip(".")
    if not low or len(low) > 253 or "." not in low:
        return False
    try:
        ipaddress.ip_address(low)
        return False
    except ValueError:
        pass
    labels = low.split(".")
    if len(labels) < 2 or labels[-1].isdigit():
        return False
    return all(_DOMAIN_LABEL_RE.fullmatch(lbl) is not None for lbl in labels)


def host_belongs_to_domain(host: str, domain: str) -> bool:
    h = host.strip().lower().rstrip(".")
    d = domain.strip().lower().rstrip(".")
    return bool(h and d and (h == d or h.endswith("." + d)))


def _is_multi_tenant_domain(domain: str) -> bool:
    low = domain.strip().lower().rstrip(".")
    return any(low == suffix or low.endswith("." + suffix) for suffix in _MULTI_TENANT_DOMAINS)


def _derive_connection_name(label: str) -> str:
    cleaned = re.sub(r"[^a-z0-9]", "", label.lower())
    if not cleaned or not cleaned[0].isalpha():
        cleaned = f"mcp{cleaned}"
    return cleaned[:32]


def load_vendors(path: Path | str | None = None) -> dict[str, Vendor]:
    """Load `vendors.json`, failing closed if its SHA-256 differs by one byte."""
    target = Path(path) if path is not None else VENDORS_FILE
    try:
        raw = target.read_bytes()
    except OSError as exc:
        raise VendorIntegrityError("unable to read vendors.json") from exc

    actual_sha256 = hashlib.sha256(raw).hexdigest()
    if not hmac.compare_digest(actual_sha256, VENDORS_SHA256):
        raise VendorIntegrityError("vendors.json SHA-256 mismatch")

    try:
        doc = strict_json_loads(raw)
    except ValueError:
        raise VendorIntegrityError("vendors.json is not valid strict JSON") from None

    if not isinstance(doc, dict) or doc.get("version") != 1:
        raise VendorIntegrityError("unsupported vendors.json version")
    items = doc.get("vendors")
    if not isinstance(items, list) or not items:
        raise VendorIntegrityError("vendors.json must contain a non-empty vendors list")

    out: dict[str, Vendor] = {}
    for entry in items:
        if not isinstance(entry, dict):
            raise VendorIntegrityError("invalid vendor entry")
        name = entry.get("name")
        domain = entry.get("domain")
        mcp_url = entry.get("mcp_url")
        if (
            not isinstance(name, str)
            or not valid_connection_name(name)
            or not isinstance(domain, str)
            or not is_valid_domain(domain)
            or not isinstance(mcp_url, str)
        ):
            raise VendorIntegrityError("malformed vendor fields")
        norm_url = canonical_resource_url(mcp_url, allow_loopback_http=False)
        url_host = urllib.parse.urlsplit(norm_url).hostname or ""
        if not host_belongs_to_domain(url_host, domain):
            raise VendorIntegrityError("vendor mcp_url outside declared domain")
        if name in out:
            raise VendorIntegrityError("duplicate vendor name")
        out[name] = Vendor(
            name=name,
            domain=domain.lower(),
            mcp_url=norm_url,
            listed=True,
            source="list",
        )
    return out


def _lookup_in_registry(domain: str, fetch: RegistryFetch) -> Vendor | None:
    """Look up an explicit domain in the MCP Registry and verify its namespace."""
    norm_domain = domain.strip().lower().rstrip(".")
    if not is_valid_domain(norm_domain) or _is_multi_tenant_domain(norm_domain):
        return None

    rev_prefix = ".".join(reversed(norm_domain.split(".")))
    if rev_prefix.startswith("io.github"):
        return None

    query_url = (
        f"{REGISTRY_SEARCH_URL}?"
        + urllib.parse.urlencode({"search": norm_domain, "version": "latest"})
    )
    raw_reply = fetch(query_url)
    if isinstance(raw_reply, Mapping):
        doc: Any = dict(raw_reply)
    elif isinstance(raw_reply, (bytes, str)):
        try:
            doc = strict_json_loads(raw_reply)
        except ValueError:
            return None
    else:
        return None

    if not isinstance(doc, dict):
        return None
    servers = doc.get("servers")
    if not isinstance(servers, list):
        return None

    matched_urls: set[str] = set()
    for item in servers:
        if not isinstance(item, Mapping):
            continue
        server = item.get("server")
        meta = item.get("_meta")
        if not isinstance(server, Mapping) or not isinstance(meta, Mapping):
            continue
        official = meta.get(OFFICIAL_REGISTRY_META_KEY)
        if not isinstance(official, Mapping):
            continue
        if official.get("status") != "active" or official.get("isLatest") is False:
            continue

        srv_name = server.get("name")
        if not isinstance(srv_name, str) or "/" not in srv_name:
            continue
        namespace, _slug = srv_name.split("/", 1)
        ns_low = namespace.strip().lower()
        if ns_low.startswith("io.github"):
            continue
        if ns_low != rev_prefix and not ns_low.startswith(rev_prefix + "."):
            continue

        remotes = server.get("remotes")
        if not isinstance(remotes, list):
            continue
        for remote in remotes:
            if not isinstance(remote, Mapping):
                continue
            if remote.get("type") not in ("streamable-http", "http"):
                continue
            raw_remote_url = remote.get("url")
            if not isinstance(raw_remote_url, str):
                continue
            try:
                norm_url = canonical_resource_url(raw_remote_url, allow_loopback_http=False)
            except AddressError:
                continue
            r_host = urllib.parse.urlsplit(norm_url).hostname or ""
            if host_belongs_to_domain(r_host, norm_domain):
                matched_urls.add(norm_url)

    if len(matched_urls) != 1:
        return None

    chosen_url = next(iter(matched_urls))
    primary_label = norm_domain.split(".")[0]
    return Vendor(
        name=_derive_connection_name(primary_label),
        domain=norm_domain,
        mcp_url=chosen_url,
        listed=False,
        source="registry",
    )


def find(
    name_or_url: str,
    *,
    fetch: RegistryFetch | None = None,
    vendors_path: Path | str | None = None,
    extra_listed: Sequence[Vendor] = (),
    allow_loopback_http: bool = False,
) -> Vendor | None:
    """Resolve `name_or_url` to a `Vendor` (listed or unlisted), or `None`."""
    if not isinstance(name_or_url, str):
        raise ValueError("name_or_url must be a string")
    raw = name_or_url.strip()
    if not raw or any(ord(c) <= 0x20 or ord(c) == 0x7F for c in raw):
        raise ValueError("invalid vendor identifier")

    listed_map = load_vendors(vendors_path)
    for extra in extra_listed:
        if not isinstance(extra, Vendor) or not extra.listed:
            raise ValueError("extra_listed entries must be listed Vendor instances")
        _ = canonical_resource_url(extra.mcp_url, allow_loopback_http=allow_loopback_http)
        listed_map[extra.name] = extra

    if "://" in raw:
        norm_url = canonical_resource_url(raw, allow_loopback_http=allow_loopback_http)
        for v in listed_map.values():
            if v.mcp_url == norm_url:
                return v
        host = (urllib.parse.urlsplit(norm_url).hostname or "").lower()
        first_label = host.split(".")[0] if not host.startswith("127.") else "local"
        return Vendor(
            name=_derive_connection_name(first_label),
            domain=host,
            mcp_url=norm_url,
            listed=False,
            source="url",
        )

    low = raw.lower().rstrip(".")
    if low in listed_map:
        return listed_map[low]
    for v in listed_map.values():
        if v.domain == low:
            return v

    # Registry fallback: only when an explicit vendor domain is given so reverse-DNS
    # verification proves ownership of that exact domain.
    if fetch is not None and is_valid_domain(low):
        return _lookup_in_registry(low, fetch)

    return None
