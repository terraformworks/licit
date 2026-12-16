"""Host admin CLI for the Licit front (`python -m licit.admin`).

Inferred · Builder C1, 16 Dec 2026.

Manages `front.sqlite` in `--data DIR`: people, pairing approvals, callers,
grants, cached connections, and masked receipts. Every write bumps the store
revision so a running front reloads on the next request. Never prints a private
connection that does not belong to the asking person.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any, TextIO

from connectors.base import Denied, Grant, Invalid, Unavailable

from . import devices
from .store import LicitStore


def _db_path(data_dir: Path) -> Path:
    return data_dir / "front.sqlite"


def _make_parser_class(out: TextIO, err: TextIO) -> type[argparse.ArgumentParser]:
    class _BoundArgumentParser(argparse.ArgumentParser):
        def _print_message(self, message: str, file: TextIO | None = None) -> None:
            if message:
                target = out if file is sys.stdout else err
                target.write(message)

    return _BoundArgumentParser


def _json_parent(parser_cls: type[argparse.ArgumentParser]) -> argparse.ArgumentParser:
    parent = parser_cls(add_help=False)
    parent.add_argument(
        "--json",
        dest="as_json",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Emit machine-readable JSON.",
    )
    return parent


def _build_parser(out: TextIO, err: TextIO) -> argparse.ArgumentParser:
    parser_cls = _make_parser_class(out, err)
    jp = _json_parent(parser_cls)
    parser = parser_cls(
        prog="python -m licit.admin",
        description="Manage Licit front people, callers, grants, and receipts.",
    )
    parser.add_argument("--data", required=True, help="Front data directory.")
    parser.add_argument(
        "--json",
        dest="as_json",
        action="store_true",
        default=False,
        help="Emit machine-readable JSON.",
    )

    sub = parser.add_subparsers(dest="group", required=True)

    sub.add_parser("init", parents=[jp], help="Initialize front.sqlite (0600).")

    stop_p = sub.add_parser("stop", parents=[jp], help="Stop all callers immediately.")
    stop_p.add_argument(
        "target",
        nargs="?",
        default="all",
        choices=("all",),
        help="Target to stop (default: all).",
    )
    lift_p = sub.add_parser("lift", parents=[jp], help="Lift the global stop.")
    lift_p.add_argument(
        "target",
        nargs="?",
        default="all",
        choices=("all",),
        help="Target to lift (default: all).",
    )

    # person add|stop|lift|list
    person_p = sub.add_parser("person", help="Manage people.")
    person_sub = person_p.add_subparsers(dest="action", required=True)
    for act, help_txt in (
        ("add", "Add a person."),
        ("stop", "Stop a person and all their callers."),
        ("lift", "Lift a stop on a person."),
    ):
        p = person_sub.add_parser(act, parents=[jp], help=help_txt)
        p.add_argument("name", help="Person name.")
    person_sub.add_parser("list", parents=[jp], help="List people.")

    # pair list|approve
    pair_p = sub.add_parser("pair", help="Manage device pairings.")
    pair_sub = pair_p.add_subparsers(dest="action", required=True)
    pair_sub.add_parser("list", parents=[jp], help="List waiting device pairings.")
    pair_app = pair_sub.add_parser("approve", parents=[jp], help="Approve a pairing code.")
    pair_app.add_argument("code", help="Pairing code (XXXX-XXXX).")
    pair_app.add_argument("--person", required=True, help="Person who owns the caller.")
    pair_app.add_argument("--caller", required=True, help="Name for this caller.")

    # caller list|stop|lift
    caller_p = sub.add_parser("caller", help="Manage approved callers.")
    caller_sub = caller_p.add_subparsers(dest="action", required=True)
    caller_list = caller_sub.add_parser("list", parents=[jp], help="List callers.")
    caller_list.add_argument("--person", default=None, help="Filter by person.")
    for act, help_txt in (
        ("stop", "Stop one caller."),
        ("lift", "Lift a stop on one caller."),
    ):
        cp = caller_sub.add_parser(act, parents=[jp], help=help_txt)
        cp.add_argument("target", help="Caller name, person/caller, or device id.")
        cp.add_argument("--person", default=None, help="Person owning the caller.")

    # grant set|revoke
    grant_p = sub.add_parser("grant", help="Manage connection grants.")
    grant_sub = grant_p.add_subparsers(dest="action", required=True)
    grant_set = grant_sub.add_parser("set", parents=[jp], help="Set a grant for a person.")
    grant_set.add_argument("person", help="Person name.")
    grant_set.add_argument("connection", help="Connection name.")
    grant_set.add_argument("--workspace", required=True, help="Provider workspace id.")
    grant_set.add_argument("--resources", required=True, help="Comma-separated resources.")

    grant_rev = grant_sub.add_parser("revoke", parents=[jp], help="Revoke a grant.")
    grant_rev.add_argument("person", help="Person name.")
    grant_rev.add_argument("connection", help="Connection name.")

    # connections [--as PERSON]
    conn_p = sub.add_parser("connections", parents=[jp], help="List cached connections.")
    conn_p.add_argument("--as", dest="as_person", default=None, help="View as one person.")

    # receipts --last N
    rcpt_p = sub.add_parser("receipts", parents=[jp], help="Show masked receipts.")
    rcpt_p.add_argument("--last", type=int, default=20, help="Number of recent receipts.")
    rcpt_p.add_argument("--as", dest="as_person", default=None, help="Filter to one person.")

    return parser


def _emit(out: TextIO, *, as_json: bool, payload: dict[str, Any], lines: Sequence[str]) -> None:
    if as_json:
        print(json.dumps(payload, sort_keys=True, separators=(",", ":")), file=out)
    else:
        for line in lines:
            print(line, file=out)


def _open_existing(data_dir: Path, clock: Callable[[], float]) -> LicitStore:
    db = _db_path(data_dir)
    if not db.exists():
        raise FileNotFoundError(f"front store not initialized: {db}")
    return LicitStore(db, clock=clock)


def _parse_resources(raw: str) -> frozenset[str]:
    items = [part.strip() for part in raw.split(",")]
    if not items or any(not part for part in items):
        raise ValueError("resources must be a comma-separated list of non-empty values")
    return frozenset(items)


def main(
    argv: Sequence[str] | None = None,
    *,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
    clock: Callable[[], float] = time.time,
) -> int:
    out = sys.stdout if stdout is None else stdout
    err = sys.stderr if stderr is None else stderr
    parser = _build_parser(out, err)
    try:
        args = parser.parse_args(list(argv) if argv is not None else None)
    except SystemExit as exc:
        return exc.code if isinstance(exc.code, int) else 2
    data_dir = Path(args.data)
    as_json = bool(getattr(args, "as_json", False))

    try:
        if args.group == "init":
            data_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
            os.chmod(data_dir, 0o700)
            with LicitStore(_db_path(data_dir), clock=clock) as store:
                rev = store.revision()
            _emit(
                out,
                as_json=as_json,
                payload={"ok": True, "revision": rev},
                lines=[f"Initialized front store at {_db_path(data_dir)}"],
            )
            return 0

        with _open_existing(data_dir, clock) as store:
            if args.group == "stop":
                store.stop(args.target)
                _emit(
                    out,
                    as_json=as_json,
                    payload={
                        "ok": True,
                        "target": args.target,
                        "active": False,
                        "revision": store.revision(),
                    },
                    lines=[f"Stopped {args.target}"],
                )
                return 0
            if args.group == "lift":
                store.lift(args.target)
                _emit(
                    out,
                    as_json=as_json,
                    payload={
                        "ok": True,
                        "target": args.target,
                        "active": True,
                        "revision": store.revision(),
                    },
                    lines=[f"Lifted {args.target}"],
                )
                return 0
            if args.group == "person":
                if args.action == "add":
                    store.add_person(args.name)
                    _emit(
                        out,
                        as_json=as_json,
                        payload={"ok": True, "person": args.name, "revision": store.revision()},
                        lines=[f"Added person {args.name}"],
                    )
                    return 0
                if args.action == "stop":
                    store.stop_person(args.name)
                    _emit(
                        out,
                        as_json=as_json,
                        payload={
                            "ok": True,
                            "person": args.name,
                            "active": False,
                            "revision": store.revision(),
                        },
                        lines=[f"Stopped person {args.name}"],
                    )
                    return 0
                if args.action == "lift":
                    store.lift_person(args.name)
                    _emit(
                        out,
                        as_json=as_json,
                        payload={
                            "ok": True,
                            "person": args.name,
                            "active": True,
                            "revision": store.revision(),
                        },
                        lines=[f"Lifted person {args.name}"],
                    )
                    return 0
                if args.action == "list":
                    people = store.list_people()
                    lines = [
                        f"{p['name']}\tactive={p['active']}\tgeneration={p['generation']}"
                        for p in people
                    ]
                    _emit(out, as_json=as_json, payload={"people": people}, lines=lines)
                    return 0

            if args.group == "pair":
                if args.action == "list":
                    waiting = store.list_pending_pairings(now=max(1, int(clock())))
                    lines = [
                        f"{w['device_id']}\tlabel={w['label']}\texpires_at={w['expires_at']}"
                        for w in waiting
                    ]
                    _emit(out, as_json=as_json, payload={"pairings": waiting}, lines=lines)
                    return 0
                if args.action == "approve":
                    approved = devices.approve(
                        store,
                        args.code,
                        args.person,
                        args.caller,
                        clock=clock,
                    )
                    payload = {**approved, "ok": True, "revision": store.revision()}
                    _emit(
                        out,
                        as_json=as_json,
                        payload=payload,
                        lines=[
                            f"Approved {approved['person']}/{approved['caller']} ({approved['device_id']})"
                        ],
                    )
                    return 0

            if args.group == "caller":
                if args.action == "list":
                    callers = store.list_callers(person=args.person)
                    lines = [
                        f"{c['person']}/{c['caller']}\tkind={c['kind']}\tkey={c['key']}\tactive={c['effective_active']}"
                        for c in callers
                    ]
                    _emit(out, as_json=as_json, payload={"callers": callers}, lines=lines)
                    return 0
                if args.action == "stop":
                    person, caller_name = store.resolve_caller_target(
                        args.target, person=args.person
                    )
                    store.stop_caller(person, caller_name)
                    _emit(
                        out,
                        as_json=as_json,
                        payload={
                            "ok": True,
                            "person": person,
                            "caller": caller_name,
                            "active": False,
                            "revision": store.revision(),
                        },
                        lines=[f"Stopped caller {person}/{caller_name}"],
                    )
                    return 0
                if args.action == "lift":
                    person, caller_name = store.resolve_caller_target(
                        args.target, person=args.person
                    )
                    store.lift_caller(person, caller_name)
                    _emit(
                        out,
                        as_json=as_json,
                        payload={
                            "ok": True,
                            "person": person,
                            "caller": caller_name,
                            "active": True,
                            "revision": store.revision(),
                        },
                        lines=[f"Lifted caller {person}/{caller_name}"],
                    )
                    return 0

            if args.group == "grant":
                if args.action == "set":
                    workspace = args.workspace.strip()
                    if not workspace:
                        raise ValueError("workspace must be non-empty")
                    resources = _parse_resources(args.resources)
                    grant = Grant(
                        principal=args.person,
                        provider=args.connection,
                        workspace=workspace,
                        resources=resources,
                    )
                    version = store.set_grant(args.person, args.connection, grant)
                    _emit(
                        out,
                        as_json=as_json,
                        payload={
                            "ok": True,
                            "person": args.person,
                            "connection": args.connection,
                            "version": version,
                            "revision": store.revision(),
                        },
                        lines=[f"Granted {args.person} on {args.connection} (v{version})"],
                    )
                    return 0
                if args.action == "revoke":
                    store.revoke_grant(args.person, args.connection)
                    _emit(
                        out,
                        as_json=as_json,
                        payload={
                            "ok": True,
                            "person": args.person,
                            "connection": args.connection,
                            "revision": store.revision(),
                        },
                        lines=[f"Revoked {args.person} on {args.connection}"],
                    )
                    return 0

            if args.group == "connections":
                if args.as_person is not None:
                    visible = store.connections_visible_to(args.as_person)
                    lines = [
                        f"{c['name']}\tconnector={c['connector']}\towner={c['owner'] or 'shared'}\tslot_set={c['slot_set']}"
                        for c in visible
                    ]
                    _emit(out, as_json=as_json, payload={"connections": visible}, lines=lines)
                    return 0
                summary = store.admin_connections_summary()
                lines = [
                    f"{c['name']}\tconnector={c['connector']}\towner=shared\tslot_set={c['slot_set']}"
                    for c in summary["connections"]
                ]
                lines.append(f"private_connections\t{summary['private_count']}")
                _emit(out, as_json=as_json, payload=summary, lines=lines)
                return 0

            if args.group == "receipts":
                if args.last < 1:
                    raise ValueError("--last must be at least 1")
                if args.as_person is not None:
                    rows = store.receipts(last=args.last, person=args.as_person)
                    lines = [
                        "\t".join(
                            (
                                str(r["id"]),
                                str(r["time"]),
                                str(r["person"]),
                                str(r["caller"] or "-"),
                                str(r["method"]),
                                str(r["connection"] or "-"),
                                str(r["operation"] or "-"),
                                str(r["outcome"]),
                                str(r["reason"] or "-"),
                            )
                        )
                        for r in rows
                    ]
                    _emit(out, as_json=as_json, payload={"receipts": rows}, lines=lines)
                    return 0
                summary = store.admin_receipts_summary(last=args.last)
                rows = summary["receipts"]
                lines = [
                    "\t".join(
                        (
                            str(r["id"]),
                            str(r["time"]),
                            str(r["person"]),
                            str(r["caller"] or "-"),
                            str(r["method"]),
                            str(r["connection"] or "-"),
                            str(r["operation"] or "-"),
                            str(r["outcome"]),
                            str(r["reason"] or "-"),
                        )
                    )
                    for r in rows
                ]
                lines.append(f"private_receipts\t{summary['private_count']}")
                if summary.get("refusal_overflow", 0) > 0:
                    lines.append(f"refusal_overflow\t{summary['refusal_overflow']}")
                _emit(out, as_json=as_json, payload=summary, lines=lines)
                return 0

    except (
        Denied,
        Invalid,
        Unavailable,
        devices.PairingError,
        ValueError,
        PermissionError,
        FileNotFoundError,
        OSError,
    ) as exc:
        msg = str(exc).strip() or "denied"
        print(f"error: {msg}", file=err)
        return 1

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
