"""Host admin CLI for Licit's broker vault (`python -m licit.broker_admin`).

Manages the broker's safe folder, key file, connections registry, and one-time
paste page. Never accepts a key from an argument, environment variable, or
standard input; the paste page is the only way in.
"""

from __future__ import annotations

import argparse
import os
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import TextIO

from connectors.base import Unavailable

from .connections import ConnectionRegistry
from .paste_page import DEFAULT_TTL_S, PastePage
from .ports import CANARY_SLOT, Connection, SlotState
from .safe_file import FileSafe, FileSafeWriter, _mkdir_0700, init_key_file, plant_canary

_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)


def _safe_dir(data_dir: Path) -> Path:
    return data_dir / "safe"


def _connections_path(data_dir: Path) -> Path:
    return data_dir / "connections.json"


def _check_key_outside_data(data_dir: Path, key_file: Path) -> None:
    data_resolved = data_dir.resolve()
    key_resolved = key_file.resolve()
    if key_resolved == data_resolved or key_resolved.is_relative_to(data_resolved):
        raise ValueError(
            "key file must not be inside the data directory; "
            "a backup of --data must not include the key"
        )


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m licit.broker_admin",
        description="Manage Licit's broker safe and connections.",
    )
    parser.add_argument("--data", required=True, help="Broker data directory.")
    parser.add_argument("--key-file", required=True, help="Path to the 0600 safe key file.")

    sub = parser.add_subparsers(dest="group", required=True)

    sub.add_parser("init", help="Create folders and key file, and plant the canary.")

    conn_parser = sub.add_parser("conn", help="Manage broker connections.")
    conn_sub = conn_parser.add_subparsers(dest="action", required=True)

    conn_add = conn_sub.add_parser("add", help="Register a connection.")
    conn_add.add_argument("--name", required=True, help="Connection name.")
    conn_add.add_argument("--connector", required=True, help="Connector type (github, linear).")
    conn_add.add_argument("--slot", required=True, help="Safe slot name.")
    conn_add.add_argument("--owner", default=None, help="Owner person for a private connection.")
    conn_add.add_argument("--workspace", default=None, help="Optional workspace ceiling.")
    conn_add.add_argument(
        "--resources",
        default=None,
        help="Optional comma-separated allowed resources ceiling.",
    )

    conn_sub.add_parser("list", help="List registered connections.")

    conn_rm = conn_sub.add_parser("remove", help="Remove a connection by name.")
    conn_rm.add_argument("name", help="Connection name to remove.")

    slot_parser = sub.add_parser("slot", help="Manage safe slots.")
    slot_sub = slot_parser.add_subparsers(dest="action", required=True)

    slot_paste = slot_sub.add_parser(
        "paste", help="Start a one-time localhost paste page for a slot."
    )
    slot_paste.add_argument("--slot", required=True, help="Safe slot name.")
    slot_paste.add_argument("--owner", default=None, help="Owner person for a private slot.")
    slot_paste.add_argument(
        "--ttl",
        type=float,
        default=DEFAULT_TTL_S,
        help="Seconds before the paste page expires.",
    )
    slot_paste.add_argument(
        "--port",
        type=int,
        default=0,
        help="Port to bind (0 picks a free ephemeral port).",
    )
    slot_paste.add_argument(
        "--bind-all",
        action="store_true",
        default=False,
        help="Bind 0.0.0.0 inside a container; publish on 127.0.0.1 only.",
    )

    slot_sub.add_parser("list", help="Describe safe slots without reading values.")

    return parser


def _cmd_init(data_dir: Path, key_file: Path, out: TextIO) -> int:
    _check_key_outside_data(data_dir, key_file)
    safe_dir = _safe_dir(data_dir)
    if data_dir.is_symlink():
        raise ValueError("data directory must not be a symlink")
    if safe_dir.is_symlink():
        raise ValueError("safe directory must not be a symlink")
    if key_file.is_symlink():
        raise ValueError("key file must not be a symlink")
    if key_file.parent.is_symlink():
        raise ValueError("key file parent directory must not be a symlink")

    _mkdir_0700(data_dir)
    try:
        dir_fd = os.open(data_dir, os.O_RDONLY | _NOFOLLOW | _O_DIRECTORY)
    except NotADirectoryError:
        raise ValueError("data directory must be a directory") from None
    except OSError as exc:
        if data_dir.is_symlink():
            raise ValueError("data directory must not be a symlink") from None
        raise PermissionError("cannot open data directory") from exc
    try:
        os.fchmod(dir_fd, 0o700)
    finally:
        os.close(dir_fd)

    _mkdir_0700(safe_dir)
    _mkdir_0700(key_file.parent)
    init_key_file(key_file)
    writer = FileSafeWriter(safe_dir, key_file)
    plant_canary(writer)
    print(f"Initialized broker vault at {data_dir}", file=out)
    return 0


def _cmd_conn_add(
    data_dir: Path,
    *,
    name: str,
    connector: str,
    slot: str,
    owner: str | None,
    workspace: str | None,
    resources: str | None,
    out: TextIO,
) -> int:
    allowed_resources: frozenset[str] | None = None
    if resources is not None:
        parts = [part.strip() for part in resources.split(",")]
        if not parts or any(not part for part in parts):
            raise ValueError("resources must be a comma-separated list of non-empty names")
        allowed_resources = frozenset(parts)
    reg = ConnectionRegistry(_connections_path(data_dir))
    conn = Connection(
        name=name,
        connector=connector,
        slot=slot,
        owner=owner,
        workspace=workspace,
        allowed_resources=allowed_resources,
    )
    reg.add(conn)
    print(f"Added connection {conn.name}", file=out)
    return 0


def _cmd_conn_list(data_dir: Path, out: TextIO) -> int:
    reg = ConnectionRegistry(_connections_path(data_dir))
    for conn in reg.all():
        scope = conn.owner if conn.owner is not None else "shared"
        print(
            f"{conn.name}\tconnector={conn.connector}\tslot={conn.slot}\towner={scope}",
            file=out,
        )
    return 0


def _cmd_conn_remove(data_dir: Path, name: str, out: TextIO) -> int:
    reg = ConnectionRegistry(_connections_path(data_dir))
    reg.remove(name)
    print(f"Removed connection {name}", file=out)
    return 0


def _cmd_slot_paste(
    data_dir: Path,
    key_file: Path,
    *,
    slot: str,
    owner: str | None,
    ttl: float,
    port: int,
    bind_all: bool,
    out: TextIO,
    err: TextIO,
) -> int:
    if slot == CANARY_SLOT:
        raise ValueError("cannot paste into the canary slot")
    conn_path = _connections_path(data_dir)
    if conn_path.exists() or conn_path.is_symlink():
        reg = ConnectionRegistry(conn_path)
        for conn in reg.all():
            if conn.slot == slot and conn.owner != owner:
                raise ValueError("slot owner does not match registered connection")
    writer = FileSafeWriter(_safe_dir(data_dir), key_file)
    if bind_all:
        print(
            "warning: --bind-all listens on 0.0.0.0; publish this port on 127.0.0.1 only.",
            file=err,
            flush=True,
        )
    if not getattr(out, "isatty", lambda: False)():
        print(
            "warning: stdout is not a terminal; an agent may be reading this link.",
            file=err,
            flush=True,
        )
    with PastePage(
        writer, slot=slot, owner=owner, ttl_s=ttl, port=port, bind_all=bind_all
    ) as page:
        print(page.url(), file=out, flush=True)
        saved = page.wait(ttl)
    if saved:
        print("Saved.", file=out)
        return 0
    print("Expired without saving.", file=err)
    return 1


def _cmd_slot_list(data_dir: Path, key_file: Path, out: TextIO) -> int:
    safe = FileSafe(_safe_dir(data_dir), key_file)
    by_slot: dict[str, SlotState] = {state.slot: state for state in safe.list_slots()}
    conn_path = _connections_path(data_dir)
    if conn_path.exists() or conn_path.is_symlink():
        reg = ConnectionRegistry(conn_path)
        for conn in reg.all():
            if conn.slot not in by_slot:
                try:
                    by_slot[conn.slot] = safe.describe(conn.slot)
                except Unavailable:
                    by_slot[conn.slot] = SlotState(
                        slot=conn.slot, is_set=False, owner=None, updated_at=None
                    )
    for slot_name in sorted(by_slot):
        state = by_slot[slot_name]
        scope = state.owner if state.owner is not None else "shared"
        updated = state.updated_at if state.updated_at is not None else "-"
        print(
            f"{state.slot}\tset={state.is_set}\towner={scope}\tupdated_at={updated}",
            file=out,
        )
    return 0


def main(
    argv: Sequence[str] | None = None,
    *,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
) -> int:
    out = sys.stdout if stdout is None else stdout
    err = sys.stderr if stderr is None else stderr
    parser = _build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    data_dir = Path(args.data)
    key_file = Path(args.key_file)

    try:
        _check_key_outside_data(data_dir, key_file)
        if args.group == "init":
            return _cmd_init(data_dir, key_file, out)
        if args.group == "conn":
            if args.action == "add":
                return _cmd_conn_add(
                    data_dir,
                    name=args.name,
                    connector=args.connector,
                    slot=args.slot,
                    owner=args.owner,
                    workspace=args.workspace,
                    resources=args.resources,
                    out=out,
                )
            if args.action == "list":
                return _cmd_conn_list(data_dir, out)
            if args.action == "remove":
                return _cmd_conn_remove(data_dir, args.name, out)
        if args.group == "slot":
            if args.action == "paste":
                return _cmd_slot_paste(
                    data_dir,
                    key_file,
                    slot=args.slot,
                    owner=args.owner,
                    ttl=args.ttl,
                    port=args.port,
                    bind_all=args.bind_all,
                    out=out,
                    err=err,
                )
            if args.action == "list":
                return _cmd_slot_list(data_dir, key_file, out)
    except (
        ValueError,
        PermissionError,
        FileExistsError,
        FileNotFoundError,
        KeyError,
        OSError,
        Unavailable,
    ) as exc:
        print(f"error: {exc}", file=err)
        return 1

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
