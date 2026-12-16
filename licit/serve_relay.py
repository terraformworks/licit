"""The Licit relay process for v0: `python -m licit.serve relay` calls `main(cfg)`.

- Its own safe (`<relay_data>/safe/`, key file `cfg.relay_key_file`) holds vendor tokens.
- Its own ledger (`<relay_data>/relay-ledger.sqlite`) for replay claims and receipts.
- An `EngineServer` with audience `relay` on `127.0.0.1:cfg.relay_port`, trusting only
  the front public key in `<front_data>/front.pub`.
- Optional `<relay_data>/vendors.local.json` (same entry shape as the packaged
  `licit/relay/vendors.json`) lets the person who runs a Licit trust their own servers.
  Local entries are merged over the packaged list when the relay starts.
- Refuses unsafe settings by their name, never by value. Never prints a key or token.
"""

from __future__ import annotations

import base64
import json
import signal
import sys
import threading
import urllib.parse
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from licit import signing
from licit.engine_server import EngineServer
from licit.ledger import Ledger
from licit.ports import valid_connection_name
from licit.relay.engine import RelayEngine
from licit.relay.mcp_client import AddressError, canonical_resource_url, strict_json_loads
from licit.relay.oauth import OAuthManager
from licit.relay.vendors import Vendor, host_belongs_to_domain, is_valid_domain
from licit.safe_file import FileSafe, FileSafeWriter
from licit.v0config import V0Config

SAFE_DIR_NAME = "safe"
LOCAL_VENDORS_NAME = "vendors.local.json"
LEDGER_NAME = "relay-ledger.sqlite"
FRONT_PUB_NAME = "front.pub"
MAX_LOCAL_VENDORS_BYTES = 64 * 1024
MAX_LOCAL_VENDORS = 50


class RelaySettingsError(RuntimeError):
    """A setting the relay will not run with. The text names the setting, never its value."""


# ------------------------------------------------------------ local vendor list


def load_local_vendors(path: str | Path, *, allow_loopback_http: bool) -> list[Vendor]:
    """Read `vendors.local.json` if it exists. Missing file -> []. Bad file -> refuse.

    Shape: {"version": 1, "vendors": [{"name", "domain", "mcp_url"}, ...]}.
    Loopback `http://` servers are accepted only when `allow_loopback_http` (dev mode).
    """
    p = Path(path)
    if not p.exists():
        return []
    if p.is_symlink() or not p.is_file():
        raise RelaySettingsError("vendors.local.json must be a regular file")
    raw = p.read_bytes()
    if len(raw) > MAX_LOCAL_VENDORS_BYTES:
        raise RelaySettingsError("vendors.local.json is too large")
    try:
        doc = strict_json_loads(raw)
    except ValueError:
        raise RelaySettingsError("vendors.local.json is not valid JSON") from None
    if not isinstance(doc, dict) or doc.get("version") != 1:
        raise RelaySettingsError("vendors.local.json needs \"version\": 1")
    items = doc.get("vendors")
    if not isinstance(items, list) or len(items) > MAX_LOCAL_VENDORS:
        raise RelaySettingsError("vendors.local.json needs a \"vendors\" list (at most 50)")

    out: dict[str, Vendor] = {}
    for entry in items:
        if not isinstance(entry, dict) or set(entry) - {"name", "domain", "mcp_url"}:
            raise RelaySettingsError("vendors.local.json has a malformed entry")
        name, domain, mcp_url = entry.get("name"), entry.get("domain"), entry.get("mcp_url")
        if not valid_connection_name(name):
            raise RelaySettingsError("vendors.local.json has a bad vendor name")
        if not isinstance(domain, str) or not isinstance(mcp_url, str):
            raise RelaySettingsError("vendors.local.json has a malformed entry")
        try:
            norm_url = canonical_resource_url(mcp_url, allow_loopback_http=allow_loopback_http)
        except (AddressError, ValueError):
            raise RelaySettingsError(
                "vendors.local.json has an mcp_url that is not https (or loopback in dev)"
            ) from None
        host = (urllib.parse.urlsplit(norm_url).hostname or "").lower()
        dom = domain.strip().lower().rstrip(".")
        loopback_ok = allow_loopback_http and host == dom
        if not loopback_ok and not (is_valid_domain(dom) and host_belongs_to_domain(host, dom)):
            raise RelaySettingsError("vendors.local.json has an mcp_url outside its domain")
        if name in out:
            raise RelaySettingsError("vendors.local.json has a duplicate vendor name")
        out[name] = Vendor(name=name, domain=dom, mcp_url=norm_url, listed=True, source="list")
    return list(out.values())


# ------------------------------------------------------------ settings checks


def read_front_public_key(front_data: str | Path) -> bytes:
    """Read `<front_data>/front.pub`: 32 raw bytes, or 64 hex characters, or base64url."""
    p = Path(front_data) / FRONT_PUB_NAME
    try:
        raw = p.read_bytes()
    except OSError:
        raise RelaySettingsError("front.pub is missing; run python -m licit.serve init") from None
    if len(raw) == signing.PUBLIC_KEY_BYTES:
        return raw
    text = raw.strip().decode("ascii", errors="replace")
    candidates: list[bytes] = []
    try:
        candidates.append(bytes.fromhex(text))
    except ValueError:
        pass
    try:
        candidates.append(base64.urlsafe_b64decode(text + "=" * (-len(text) % 4)))
    except ValueError:
        pass
    for c in candidates:
        if len(c) == signing.PUBLIC_KEY_BYTES:
            return c
    raise RelaySettingsError("front.pub does not hold a 32-byte public key")


def check_settings(cfg: V0Config) -> None:
    """Refuse settings the relay must not run with. Names the setting, never its value."""
    if not cfg.relay_enabled:
        raise RelaySettingsError("relay_enabled is false")
    data = Path(cfg.relay_data).resolve()
    key = Path(cfg.relay_key_file).resolve()
    if key == data or key.is_relative_to(data):
        raise RelaySettingsError("relay_key_file must be outside relay_data")
    if not Path(cfg.relay_key_file).is_file():
        raise RelaySettingsError("relay_key_file is missing; run python -m licit.serve init")
    if cfg.mode == "aws" and not cfg.public_origin.startswith("https://"):
        raise RelaySettingsError("public_origin must be https in aws mode")
    for name in ("broker_data", "front_data", "console_data"):
        other = Path(getattr(cfg, name)).resolve()
        if other == data:
            raise RelaySettingsError(f"relay_data must differ from {name}")


def oauth_urls(cfg: V0Config) -> tuple[str | None, str]:
    """(public client URL or None, redirect URI). CIMD needs https, so dev uses None."""
    origin = cfg.public_origin.rstrip("/")
    redirect = origin + "/oauth/callback"
    if origin.startswith("https://"):
        return origin + "/oauth/client.json", redirect
    return None, redirect


# ------------------------------------------------------------ build and run


@dataclass
class RelayParts:
    engine: RelayEngine
    server: EngineServer
    ledger: Ledger
    local_vendors: list[Vendor]

    def stop(self) -> None:
        try:
            self.server.stop()
        finally:
            self.ledger.close()


def build(cfg: V0Config) -> RelayParts:
    """Make the relay's safe, ledger, engine and server. Does not start the server."""
    check_settings(cfg)
    front_pub = read_front_public_key(cfg.front_data)
    dev = cfg.mode == "dev"

    Path(cfg.relay_data).mkdir(parents=True, exist_ok=True, mode=0o700)
    # The safe lives in `<relay_data>/safe/`, where `licit.serve init` made it and planted
    # its canary, apart from the ledger and the records next to it.
    safe_root = Path(cfg.relay_data) / SAFE_DIR_NAME
    safe_root.mkdir(exist_ok=True, mode=0o700)
    safe = FileSafe(safe_root, cfg.relay_key_file)
    writer = FileSafeWriter(safe_root, cfg.relay_key_file)
    local = load_local_vendors(Path(cfg.relay_data) / LOCAL_VENDORS_NAME, allow_loopback_http=dev)

    public_url, redirect_uri = oauth_urls(cfg)
    oauth = OAuthManager(
        safe=safe,
        safe_writer=writer,
        public_url=public_url,
        redirect_uri=redirect_uri,
        allow_loopback_http=dev,
    )
    engine = RelayEngine(
        safe=safe,
        oauth=oauth,
        safe_writer=writer,
        records_path=Path(cfg.relay_data) / "relay-connections.json",
        extra_listed_vendors=local,
        allow_loopback_http=dev,
    )
    ledger = Ledger(Path(cfg.relay_data) / LEDGER_NAME)
    server = EngineServer(
        engine,
        audience="relay",
        trusted_keys={signing.key_id(front_pub): front_pub},
        ledger=ledger,
        describe=engine.describe,
        control=engine.control,
        bind=("127.0.0.1", cfg.relay_port),
    )
    return RelayParts(engine=engine, server=server, ledger=ledger, local_vendors=local)


def main(cfg: V0Config) -> int:
    try:
        parts = build(cfg)
        parts.server.start()
    except RelaySettingsError as exc:
        print(f"licit relay: refused: {exc}", file=sys.stderr)
        return 2
    except (OSError, ValueError, PermissionError) as exc:
        print(f"licit relay: could not start ({type(exc).__name__})", file=sys.stderr)
        return 2

    stop = threading.Event()

    def _on_signal(_signum: int, _frame: Any) -> None:
        stop.set()

    signal.signal(signal.SIGTERM, _on_signal)
    signal.signal(signal.SIGINT, _on_signal)
    host, port = parts.server.address
    print(
        json.dumps({"relay": "listening", "host": host, "port": port,
                    "local_vendors": len(parts.local_vendors)}),
        file=sys.stderr,
        flush=True,
    )
    try:
        while not stop.wait(1.0):
            pass
    finally:
        parts.stop()
    print("licit relay: stopped", file=sys.stderr, flush=True)
    return 0


if __name__ == "__main__":  # pragma: no cover
    from licit.v0config import load

    raise SystemExit(main(load()))
