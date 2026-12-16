"""Import remote MCP server URLs from Claude Code, Codex and Cursor configs.

Inferred · Builder E, 16 Dec 2026 (updated for fix round 1: M10).
- Reads only explicit paths passed by the caller (never touches `~` on its own).
- Supports Claude Code (`.mcp.json`, `.claude.json`), Cursor (`.cursor/mcp.json`)
  and Codex (`config.toml` via stdlib `tomllib`, or JSON).
- Restricts server names to printable ASCII identifier characters (`[A-Za-z0-9._-]`)
  with no whitespace, control characters or Unicode line/paragraph separators.
- Returns ONLY `https://` URLs with userinfo, query strings and fragments stripped,
  keeping only short well-known paths (`/`, `/mcp`, `/sse`) and dropping any other
  path so path-embedded secrets are never copied.
- Never reads, copies or retains headers, environment variables, tokens, command
  paths or command arguments. Local command-based servers are reported by name
  only with status `"stays local"`.
"""

from __future__ import annotations

import os
import re
import tomllib
import urllib.parse
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

from .mcp_client import strict_json_loads

MAX_CONFIG_BYTES = 1024 * 1024
MAX_SERVER_NAME_CHARS = 64
STAYS_LOCAL = "stays local"
_SAFE_SERVER_NAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_WELL_KNOWN_PATHS: frozenset[str] = frozenset({"/", "/mcp", "/sse"})


def _clean_name(raw_name: Any) -> str | None:
    """Accept only bounded printable ASCII identifier names without separators (M10)."""
    if not isinstance(raw_name, str):
        return None
    trimmed = raw_name.strip()
    if not trimmed or len(trimmed) > MAX_SERVER_NAME_CHARS:
        return None
    if _SAFE_SERVER_NAME_RE.fullmatch(trimmed) is None:
        return None
    return trimmed


def _sanitize_remote_https_url(raw_url: Any) -> str | None:
    """Strip userinfo, query, fragment and non-well-known paths; require `https://`."""
    if not isinstance(raw_url, str):
        return None
    trimmed = raw_url.strip()
    if not trimmed or len(trimmed) > 2048:
        return None
    if any(ord(ch) <= 0x20 or ord(ch) >= 0x7F for ch in trimmed):
        return None
    try:
        parsed = urllib.parse.urlsplit(trimmed)
    except ValueError:
        return None
    if parsed.scheme.lower() != "https":
        return None
    host = parsed.hostname
    if not host:
        return None
    try:
        port = parsed.port
    except ValueError:
        return None
    if port is not None and not (1 <= port <= 65535):
        return None

    host_low = host.lower()
    netloc = f"[{host_low}]" if ":" in host_low else host_low
    if port is not None and port != 443:
        netloc = f"{netloc}:{port}"

    raw_path = (parsed.path or "/").rstrip("/") or "/"
    # M10: Keep only fixed well-known endpoints; drop arbitrary paths that may hold secrets.
    safe_path = raw_path if raw_path in _WELL_KNOWN_PATHS else "/"
    return urllib.parse.urlunsplit(("https", netloc, safe_path, "", ""))


def _parse_config_file(path: Path) -> Mapping[str, Any] | None:
    try:
        st = path.stat()
    except OSError:
        return None
    if not os.path.isfile(path) or st.st_size > MAX_CONFIG_BYTES:
        return None
    try:
        raw = path.read_bytes()
    except OSError:
        return None
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None

    suffix = path.suffix.lower()
    if suffix == ".toml":
        try:
            doc = tomllib.loads(text)
            return doc if isinstance(doc, Mapping) else None
        except (tomllib.TOMLDecodeError, RecursionError, ValueError, MemoryError):
            return None

    try:
        parsed = strict_json_loads(text)
        if isinstance(parsed, Mapping):
            return parsed
    except (ValueError, RecursionError, MemoryError):
        pass

    try:
        doc = tomllib.loads(text)
        return doc if isinstance(doc, Mapping) else None
    except (tomllib.TOMLDecodeError, RecursionError, ValueError, MemoryError):
        return None


def _iter_server_tables(doc: Mapping[str, Any]) -> Iterable[Mapping[str, Any]]:
    for top_key in ("mcpServers", "mcp_servers", "servers"):
        section = doc.get(top_key)
        if isinstance(section, Mapping):
            yield section

    # Claude Code `~/.claude.json` also nests per-project `mcpServers`.
    projects = doc.get("projects")
    if isinstance(projects, Mapping):
        for proj_cfg in projects.values():
            if isinstance(proj_cfg, Mapping):
                for key in ("mcpServers", "mcp_servers"):
                    sub = proj_cfg.get(key)
                    if isinstance(sub, Mapping):
                        yield sub


def inspect_mcp_settings(
    paths: Iterable[str | os.PathLike[str]],
) -> dict[str, list[dict[str, str]]]:
    """Scan settings files and return `{"remote": [...], "local": [...]}`."""
    remote: list[dict[str, str]] = []
    local: list[dict[str, str]] = []
    seen_remote: set[tuple[str, str]] = set()
    seen_local: set[str] = set()

    for raw_path in paths:
        path = Path(raw_path)
        doc = _parse_config_file(path)
        if doc is None:
            continue

        for table in _iter_server_tables(doc):
            for raw_srv_name, entry in table.items():
                if not isinstance(entry, Mapping):
                    continue
                name = _clean_name(raw_srv_name)
                if name is None:
                    continue

                # Inspect ONLY url vs command presence; never touch headers, env or args.
                raw_url = entry.get("url") if "url" in entry else entry.get("serverUrl")
                has_command = isinstance(entry.get("command"), str) and bool(
                    entry.get("command", "").strip()
                )
                srv_type = entry.get("type")
                is_stdio = isinstance(srv_type, str) and srv_type.strip().lower() == "stdio"

                if raw_url is not None and not is_stdio and not has_command:
                    clean_url = _sanitize_remote_https_url(raw_url)
                    if clean_url is not None and (name, clean_url) not in seen_remote:
                        seen_remote.add((name, clean_url))
                        remote.append({"name": name, "url": clean_url})
                elif has_command or is_stdio:
                    if name not in seen_local:
                        seen_local.add(name)
                        local.append({"name": name, "status": STAYS_LOCAL})

    return {"remote": remote, "local": local}


def find_remote_servers(
    paths: Iterable[str | os.PathLike[str]],
) -> list[dict[str, str]]:
    """Return `[{'name': ..., 'url': ...}]` for remote HTTPS MCP servers only."""
    return inspect_mcp_settings(paths)["remote"]


def find_local_servers(
    paths: Iterable[str | os.PathLike[str]],
) -> list[dict[str, str]]:
    """Return `[{'name': ..., 'status': 'stays local'}]` for command-based servers."""
    return inspect_mcp_settings(paths)["local"]
