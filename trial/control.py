"""Local control and operation ledger. Only trusted fixture code opens these files."""

import hashlib
import json
import sqlite3
import time
from contextlib import closing, contextmanager
from dataclasses import dataclass
from pathlib import Path
from uuid import uuid4

from .policy import PEOPLE, TOOLS, Denied, Unavailable, initial_gates

ACCESS_TTL_NS = 60_000_000_000
NEXT_STATE = {
    "ready": "reserved",
    "reserved": "burned",
    "burned": "admitted",
    "sent": "confirmed",
    "confirmed": "released",
}


@dataclass(frozen=True)
class Channel:
    agent: str
    attempt: str


def digest(*parts):
    return hashlib.sha256(json.dumps(parts, separators=(",", ":")).encode()).hexdigest()


def connect(path):
    # Never silently create a replacement authority on the request path.
    db = sqlite3.connect(path.as_uri() + "?mode=rw", uri=True, isolation_level=None)
    db.row_factory = sqlite3.Row
    return db


class Control:
    def __init__(self, root):
        self.live = Path(root).resolve() / "control.sqlite"
        self.witness = self.live.with_name("witness.sqlite")
        self.anchor = self.live.with_name("high-water.sqlite")

    @classmethod
    def create(cls, root):
        ctl = cls(root)
        for path in (ctl.live, ctl.witness, ctl.anchor):
            path.touch(mode=0o600, exist_ok=False)
        with closing(connect(ctl.live)) as db:
            db.executescript("""
                CREATE TABLE sequence (id INTEGER PRIMARY KEY, revision INTEGER);
                INSERT INTO sequence VALUES(1,0);
                CREATE TABLE gates (name TEXT PRIMARY KEY, active INTEGER, generation INTEGER);
                CREATE TABLE channels (agent TEXT PRIMARY KEY, attempt TEXT UNIQUE,
                                       until_ns INTEGER NOT NULL,
                                       restricted INTEGER NOT NULL DEFAULT 0);
                CREATE TABLE inbox (
                    ref TEXT PRIMARY KEY, agent TEXT, attempt TEXT, tool TEXT, target TEXT,
                    binding TEXT, intent TEXT, state TEXT, expires INTEGER, approval TEXT,
                    UNIQUE(intent)
                );
                CREATE TABLE events (
                    id INTEGER PRIMARY KEY, time_ns INTEGER, agent TEXT, ref TEXT, kind TEXT
                );
                CREATE TABLE proofs (intent TEXT PRIMARY KEY, burned_ns INTEGER);
            """)
            db.executemany("INSERT INTO gates VALUES(?,?,1)", initial_gates())
        with closing(connect(ctl.witness)) as db:
            db.execute("CREATE TABLE journal(revision INTEGER PRIMARY KEY)")
            db.execute("INSERT INTO journal VALUES(0)")
        with closing(connect(ctl.anchor)) as db:
            db.execute("CREATE TABLE high_water(revision INTEGER NOT NULL)")
            db.execute("INSERT INTO high_water VALUES(0)")
        return ctl

    @contextmanager
    def transaction(self, *, fault=None, admin=False):
        """Serialize changes. A missing journal tail or ambiguous commit freezes the trial.

        The high-water file models an independently retained sequence outside
        both backups. It records intent, never authority. A live commit must
        precede mirror confirmation. A missing or stale file blocks admission.
        """
        try:
            with (
                closing(connect(self.live)) as db,
                closing(connect(self.witness)) as journal,
                closing(connect(self.anchor)) as anchor,
            ):
                db.execute("BEGIN IMMEDIATE")
                # Also wait for the previous writer to complete its mirror.
                journal.execute("BEGIN IMMEDIATE")
                live = db.execute("SELECT revision FROM sequence WHERE id=1").fetchone()
                last = journal.execute("SELECT max(revision) FROM journal").fetchone()
                high = anchor.execute("SELECT revision FROM high_water").fetchone()
                if not live or not high or live[0] != last[0] or last[0] != high[0]:
                    raise Unavailable()
                if not admin and not self.gate(db, "control"):
                    raise Unavailable()
                yield db
                if not db.total_changes:
                    db.rollback()
                    return
                revision = live[0] + 1
                anchor.execute("UPDATE high_water SET revision=?", (revision,))
                if fault == "live":
                    raise Unavailable()
                db.execute("UPDATE sequence SET revision=? WHERE id=1", (revision,))
                db.commit()
                if fault == "mirror":
                    raise Unavailable()
                journal.execute("INSERT INTO journal VALUES(?)", (revision,))
                journal.commit()
        except sqlite3.Error as error:
            raise Unavailable() from error

    @staticmethod
    def event(db, agent, ref, kind):
        db.execute(
            "INSERT INTO events(time_ns,agent,ref,kind) VALUES(?,?,?,?)",
            (time.time_ns(), agent, ref, kind),
        )

    def audit(self):
        with self.transaction(admin=True) as db:
            return [dict(row) for row in db.execute("SELECT * FROM events ORDER BY id")]

    @staticmethod
    def gate(db, name):
        row = db.execute(
            "SELECT generation FROM gates WHERE name=? AND active=1", (name,)
        ).fetchone()
        return row[0] if row else None

    def change(self, name, *, active, fault=None):
        """Supervisor-only. Every change fences prepared work, including reactivation."""
        with self.transaction(admin=True, fault=fault) as db:
            if (
                db.execute(
                    "UPDATE gates SET active=?, generation=generation+1 WHERE name=?",
                    (active, name),
                ).rowcount
                != 1
            ):
                raise Denied()
            for agent, person in PEOPLE.items():
                if name in ("agent:" + agent, "person:" + person, "control"):
                    db.execute("UPDATE channels SET attempt=? WHERE agent=?", (uuid4().hex, agent))
            self.event(db, "supervisor", None, "enable" if active else "hold")

    def launch(self, agent):
        if agent not in PEOPLE:
            raise Denied()
        channel = Channel(agent, uuid4().hex)
        with self.transaction() as db:
            db.execute(
                """INSERT INTO channels(agent,attempt,until_ns) VALUES(?,?,?)
                          ON CONFLICT(agent) DO UPDATE SET attempt=excluded.attempt,
                          until_ns=excluded.until_ns""",
                (agent, channel.attempt, time.time_ns() + ACCESS_TTL_NS),
            )
            self.identity(db, channel)
            self.event(db, agent, None, "launch")
        return channel

    def renew(self, channel):
        """Only the supervisor may renew the current, still-enrolled channel."""
        with self.transaction() as db:
            self.identity(db, channel, check_expiry=False)
            now = time.time_ns()
            if db.execute(
                "UPDATE channels SET until_ns=? WHERE attempt=? AND until_ns<=?",
                (now + ACCESS_TTL_NS, channel.attempt, now + ACCESS_TTL_NS // 4),
            ).rowcount:
                self.event(db, channel.agent, None, "renewed")

    def identity(self, db, channel, *, check_expiry=True):
        person = PEOPLE.get(channel.agent)
        current = db.execute("SELECT * FROM channels WHERE agent=?", (channel.agent,)).fetchone()
        if (
            not person
            or not current
            or current["attempt"] != channel.attempt
            or (check_expiry and current["until_ns"] <= time.time_ns())
            or not self.gate(db, "person:" + person)
            or not self.gate(db, "agent:" + channel.agent)
        ):
            raise Denied()
        return person, bool(current["restricted"])

    def binding(self, db, channel, name):
        """Resolve the account and the full granting path from trusted state only."""
        person, restricted = self.identity(db, channel)
        tool = TOOLS.get(name)
        if not tool or (restricted and not tool.restricted):
            raise Denied()
        grant = next((g for g in tool.grants if self.gate(db, f"grant:{person}:{g}")), None)
        if not grant:
            raise Denied()
        dependencies = (
            "control",
            "person:" + person,
            "agent:" + channel.agent,
            f"grant:{person}:{grant}",
            "tool:" + name,
            "slot:" + tool.slot,
        )
        versions = [(dep, self.gate(db, dep)) for dep in dependencies]
        if any(not generation for _, generation in versions):
            raise Denied()
        return digest(versions)

    def list_tools(self, channel):
        with self.transaction() as db:
            self.identity(db, channel)
            names = []
            for name in sorted(TOOLS):
                try:
                    self.binding(db, channel, name)
                except Denied:
                    continue
                names.append(name)
            return names

    def prepare(self, channel, name, target, ref):
        with self.transaction() as db:
            binding = self.binding(db, channel, name)
            if target not in TOOLS[name].targets:
                raise Denied()
            existing = db.execute("SELECT * FROM inbox WHERE ref=?", (ref,)).fetchone()
            if existing:
                if (existing["agent"], existing["tool"], existing["target"]) != (
                    channel.agent,
                    name,
                    target,
                ):
                    raise Denied()
                if existing["binding"] != binding:
                    raise Denied()
                if existing["state"] == "ready" and existing["expires"] <= time.time_ns():
                    return "expired"
                return existing["state"]
            intent = digest(ref, channel.agent, channel.attempt, name, target, binding)
            state = "pending" if TOOLS[name].effect else "ready"
            db.execute(
                "INSERT INTO inbox VALUES(?,?,?,?,?,?,?,?,?,NULL)",
                (
                    ref,
                    channel.agent,
                    channel.attempt,
                    name,
                    target,
                    binding,
                    intent,
                    state,
                    time.time_ns() + 180_000_000_000,
                ),
            )
            self.event(db, channel.agent, ref, state)
            return state

    def verify(self, db, channel, ref, expected):
        row = db.execute("SELECT * FROM inbox WHERE ref=?", (ref,)).fetchone()
        if (
            not row
            or row["agent"] != channel.agent
            or row["attempt"] != channel.attempt
            or row["state"] != expected
            or row["expires"] <= time.time_ns()
            or row["binding"] != self.binding(db, channel, row["tool"])
            or row["intent"]
            != digest(
                ref, channel.agent, channel.attempt, row["tool"], row["target"], row["binding"]
            )
        ):
            raise Denied()
        return row

    def approve_fixture(self, channel, ref, target):
        """A test-only exact approval. There is no approval method on the MCP surface."""
        with self.transaction() as db:
            row = self.verify(db, channel, ref, "pending")
            if row["target"] != target:
                raise Denied()
            db.execute("UPDATE inbox SET approval=intent, state='ready' WHERE ref=?", (ref,))
            self.event(db, channel.agent, ref, "approved")

    def status(self, channel, ref):
        with self.transaction() as db:
            row = db.execute("SELECT * FROM inbox WHERE ref=?", (ref,)).fetchone()
            if (
                not row
                or row["agent"] != channel.agent
                or self.binding(db, channel, row["tool"]) != row["binding"]
            ):
                raise Denied()
            state = row["state"]
            if state not in {"pending", "ready", "released", "confirmed"}:
                return "unknown"
            if state in {"pending", "ready"} and (
                row["attempt"] != channel.attempt or row["expires"] <= time.time_ns()
            ):
                return "expired"
            return state

    def transition(self, channel, ref, expected, state):
        if NEXT_STATE.get(expected) != state:
            raise Denied()
        with self.transaction() as db:
            row = self.verify(db, channel, ref, expected)
            if state == "burned" and TOOLS[row["tool"]].effect:
                if not row["approval"] or row["approval"] != row["intent"]:
                    raise Denied()
                db.execute("INSERT INTO proofs VALUES(?,?)", (row["intent"], time.time_ns()))
            if (
                state == "admitted"
                and TOOLS[row["tool"]].effect
                and not db.execute(
                    "SELECT 1 FROM proofs WHERE intent=?", (row["intent"],)
                ).fetchone()
            ):
                raise Denied()
            if state == "released" and TOOLS[row["tool"]].restricted:
                # Conservative fixture: successors retain the restriction. No model-selected
                # public calls, including a status action, may follow a restricted read.
                db.execute("UPDATE channels SET restricted=1 WHERE agent=?", (channel.agent,))
            db.execute("UPDATE inbox SET state=? WHERE ref=?", (state, ref))
            self.event(db, channel.agent, ref, state)
            return row["tool"], row["target"]
