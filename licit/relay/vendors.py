"""Pinned list of official vendor MCP servers for Licit's relay.

Inferred · Builder E, 16 Dec 2026 (updated for fix round 1: listed vendors only, M11).
- `vendors.json` ships inside the package and is pinned by its SHA-256 digest
  (`VENDORS_SHA256`) on every load. A real cryptographic signature comes later
  with signed releases (`licit/README.md` decision L-8).
- `find` resolves ONLY listed vendors (by exact listed vendor name or exact
  listed MCP URL). Free URLs and MCP Registry lookups are disabled with no flag
  to re-enable them.
- Each vendor entry may declare an optional `scopes` list of read-only OAuth
  scopes so the relay never requests write or admin scopes (M11).
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import re
import urllib.parse
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from licit.ports import valid_connection_name

from .mcp_client import (
    AddressError,
    canonical_resource_url,
    strict_json_loads,
)

VENDORS_SHA256 = "76eef96ecefdee34411299f1a25765bf8186514e962d076ecf6621cf45f62a90"
VENDORS_FILE = Path(__file__).with_name("vendors.json")

_DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_SCOPE_TOKEN_RE = re.compile(r"^[\x21\x23-\x5b\x5d-\x7e]{1,128}$")


class VendorIntegrityError(RuntimeError):
    """`vendors.json` failed its pinned SHA-256 check or schema check."""


@dataclass(frozen=True)
class Vendor:
    name: str
    domain: str
    mcp_url: str
    listed: bool = True
    source: str = "list"
    scopes: tuple[str, ...] | None = None

    def __post_init__(self) -> None:
        if not valid_connection_name(self.name):
            raise ValueError(f"invalid vendor name: {self.name!r}")
        if not isinstance(self.domain, str) or not self.domain:
            raise ValueError("vendor domain must be non-empty")
        if not isinstance(self.mcp_url, str) or not self.mcp_url:
            raise ValueError("vendor mcp_url must be non-empty")
        if not isinstance(self.listed, bool):
            raise ValueError("vendor listed must be a bool")
        if self.source not in ("list", "url", "registry"):
            raise ValueError(f"unsupported vendor source: {self.source!r}")
        if self.scopes is not None:
            if not isinstance(self.scopes, tuple) or not all(
                isinstance(s, str) and _SCOPE_TOKEN_RE.fullmatch(s) is not None
                for s in self.scopes
            ):
                raise ValueError("vendor scopes must be a tuple of valid RFC 6749 scope tokens")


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


def _parse_scopes(raw_scopes: object) -> tuple[str, ...] | None:
    if raw_scopes is None:
        return None
    if not isinstance(raw_scopes, list) or not all(
        isinstance(s, str) and _SCOPE_TOKEN_RE.fullmatch(s) is not None for s in raw_scopes
    ):
        raise VendorIntegrityError("invalid vendor scopes")
    return tuple(raw_scopes)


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
        if not isinstance(entry, dict) or set(entry) - {"name", "domain", "mcp_url", "scopes"}:
            raise VendorIntegrityError("invalid vendor entry")
        name = entry.get("name")
        domain = entry.get("domain")
        mcp_url = entry.get("mcp_url")
        scopes = _parse_scopes(entry.get("scopes"))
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
            scopes=scopes,
        )
    return out


def find(
    name_or_url: str,
    *,
    vendors_path: Path | str | None = None,
    extra_listed: Sequence[Vendor] = (),
    allow_loopback_http: bool = False,
) -> Vendor | None:
    """Resolve `name_or_url` strictly to a listed `Vendor`, or `None`."""
    if not isinstance(name_or_url, str):
        raise ValueError("name_or_url must be a string")
    raw = name_or_url.strip()
    if not raw or any(ord(c) <= 0x20 or ord(c) == 0x7F for c in raw):
        raise ValueError("invalid vendor identifier")

    listed_map = load_vendors(vendors_path)
    for extra in extra_listed:
        if not isinstance(extra, Vendor) or not extra.listed:
            raise ValueError("extra_listed entries must be listed Vendor instances")
        norm_extra = canonical_resource_url(
            extra.mcp_url, allow_loopback_http=allow_loopback_http
        )
        listed_map[extra.name] = Vendor(
            name=extra.name,
            domain=extra.domain,
            mcp_url=norm_extra,
            listed=True,
            source="list",
            scopes=extra.scopes,
        )

    if "://" in raw:
        parsed_raw = urllib.parse.urlsplit(raw)
        if not parsed_raw.hostname or parsed_raw.hostname.endswith("."):
            return None
        try:
            norm_url = canonical_resource_url(raw, allow_loopback_http=allow_loopback_http)
        except AddressError:
            return None
        for v in listed_map.values():
            if v.mcp_url == norm_url:
                return v
        return None

    low = raw.lower()
    return listed_map.get(low)
