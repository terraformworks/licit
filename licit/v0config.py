"""Shared settings for the Licit v0 processes (front, broker, relay, intake, console).

One JSON file describes a whole install.
Every v0 process loads it with `load()`. No secret value lives in this file except
`edge_secret` (a shared header value between the HTTPS edge and the console) and
`owner_token_sha256` (a hash, not the token).

File location: the path in env `LICIT_CONFIG`, else `/etc/licit/config.json`.
"""

from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass
from pathlib import Path

DEFAULT_CONFIG_PATH = "/etc/licit/config.json"
EDGE_HEADER = "x-licit-edge"

FRONT_PORT = 8811
BROKER_PORT = 8812
RELAY_PORT = 8813
INTAKE_PORT = 8814
CONSOLE_PORT = 8080
OAUTH_PORT = 8815


@dataclass(frozen=True)
class V0Config:
    mode: str  # "aws" or "dev"
    public_origin: str  # what browsers and agents use, e.g. https://x.execute-api...amazonaws.com
    edge_secret: str | None  # console requires header x-licit-edge == this; None in dev
    owner_token_sha256: str | None  # sha256 hex of the one-time owner claim token
    front_data: str
    broker_data: str
    broker_key_file: str  # outside broker_data
    relay_data: str
    relay_key_file: str  # outside relay_data
    relay_enabled: bool
    intake_token_file: str  # shared by broker (intake) and console only
    console_token_file: str  # shared by front (connect routes) and console only
    console_data: str
    console_bind: str  # "0.0.0.0" on aws, "127.0.0.1" in dev
    front_port: int = FRONT_PORT
    broker_port: int = BROKER_PORT
    relay_port: int = RELAY_PORT
    intake_port: int = INTAKE_PORT
    console_port: int = CONSOLE_PORT
    oauth_port: int = OAUTH_PORT

    def to_json(self) -> str:
        return json.dumps(asdict(self), indent=2, sort_keys=True)

    @property
    def front_url(self) -> str:
        return f"http://127.0.0.1:{self.front_port}"

    @property
    def broker_url(self) -> str:
        return f"http://127.0.0.1:{self.broker_port}"

    @property
    def relay_url(self) -> str:
        return f"http://127.0.0.1:{self.relay_port}"

    @property
    def intake_url(self) -> str:
        return f"http://127.0.0.1:{self.intake_port}"

    @property
    def oauth_url(self) -> str:
        return f"http://127.0.0.1:{self.oauth_port}"


def from_dict(raw: dict) -> V0Config:
    fields = {f for f in V0Config.__dataclass_fields__}
    unknown = set(raw) - fields
    if unknown:
        raise ValueError(f"unknown config keys: {sorted(unknown)}")
    cfg = V0Config(**raw)
    if cfg.mode not in ("aws", "dev"):
        raise ValueError("mode must be 'aws' or 'dev'")
    if not cfg.public_origin.startswith(("https://", "http://127.0.0.1", "http://localhost")):
        raise ValueError("public_origin must be https, or loopback http in dev")
    if cfg.mode == "aws" and not cfg.edge_secret:
        raise ValueError("edge_secret is required in aws mode")
    return cfg


def load(path: str | None = None) -> V0Config:
    p = Path(path or os.environ.get("LICIT_CONFIG") or DEFAULT_CONFIG_PATH)
    return from_dict(json.loads(p.read_text(encoding="utf-8")))


def aws_config(*, public_origin: str, edge_secret: str, owner_token_sha256: str,
               relay_enabled: bool = True) -> V0Config:
    return V0Config(
        mode="aws", public_origin=public_origin, edge_secret=edge_secret,
        owner_token_sha256=owner_token_sha256,
        front_data="/var/lib/licit/front", broker_data="/var/lib/licit/broker",
        broker_key_file="/etc/licit/broker.key", relay_data="/var/lib/licit/relay",
        relay_key_file="/etc/licit/relay.key", relay_enabled=relay_enabled,
        intake_token_file="/etc/licit/intake.token",
        console_token_file="/etc/licit/console.token", console_data="/var/lib/licit/console",
        console_bind="0.0.0.0",
    )


def dev_config(home: str | Path, *, owner_token_sha256: str | None = None,
               console_port: int = CONSOLE_PORT, relay_enabled: bool = True) -> V0Config:
    h = Path(home)
    return V0Config(
        mode="dev", public_origin=f"http://127.0.0.1:{console_port}", edge_secret=None,
        owner_token_sha256=owner_token_sha256,
        front_data=str(h / "front"), broker_data=str(h / "broker"),
        broker_key_file=str(h / "keys" / "broker.key"), relay_data=str(h / "relay"),
        relay_key_file=str(h / "keys" / "relay.key"), relay_enabled=relay_enabled,
        intake_token_file=str(h / "keys" / "intake.token"),
        console_token_file=str(h / "keys" / "console.token"), console_data=str(h / "console"),
        console_bind="127.0.0.1", console_port=console_port,
    )
