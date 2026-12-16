"""The fixture broker runs in its own process. It has no network adapter."""

import json
import sqlite3
import subprocess
import sys
from contextlib import closing, suppress
from pathlib import Path

from .control import Channel, Control, connect
from .policy import Denied, Unavailable

# Only these fixed, public synthetic records can cross the process boundary.
FIXTURES = {
    ("handbook_read", "welcome"): "Welcome to the synthetic workspace.",
    ("finance_read", "forecast"): "Synthetic forecast: steady.",
    ("bulletin_read", "latest"): "A new fixture operation is available.",
    ("fixture_ack", "alpha"): "Acknowledged.",
    ("fixture_ack", "beta"): "Acknowledged.",
}


class Sink:
    """Independent observations. No uniqueness constraint hides duplicate sends."""

    def __init__(self, root):
        self.path = Path(root).resolve() / "observations.sqlite"

    def initialize(self):
        self.path.touch(mode=0o600, exist_ok=False)
        with closing(connect(self.path)) as db:
            db.execute("CREATE TABLE observations (ref TEXT, event TEXT)")

    def observe(self, ref, event):
        with closing(connect(self.path)) as db:
            db.execute("INSERT INTO observations VALUES(?,?)", (ref, event))

    def counts(self, ref=None):
        query = "SELECT event,count(*) FROM observations"
        if ref is not None:
            query += " WHERE ref=?"
        with closing(connect(self.path)) as db:
            counts = dict(db.execute(query + " GROUP BY event", () if ref is None else (ref,)))
        return tuple(counts.get(k, 0) for k in ("lookup", "send", "release"))


def dispatch(ctl, sink, channel, ref, checkpoint):
    ctl.transition(channel, ref, "ready", "reserved")
    checkpoint("before_lookup")
    with ctl.transaction() as db:
        row = ctl.verify(db, channel, ref, "reserved")
        # No secret, provider or HTTP client exists in this fixture. A successful
        # lookup represents selecting the fixed fixture entry at the broker.
        operation = (row["tool"], row["target"])
        if operation not in FIXTURES:
            raise Denied()
        sink.observe(ref, "lookup")
    checkpoint("before_proof")
    ctl.transition(channel, ref, "reserved", "burned")
    checkpoint("after_proof")
    ctl.transition(channel, ref, "burned", "admitted")
    checkpoint("after_consume")
    # A single local writer serializes the last check and the fake handoff
    # with revocation. Never extend this transaction across a network call.
    with ctl.transaction() as db:
        ctl.verify(db, channel, ref, "admitted")
        sink.observe(ref, "send")
        db.execute("UPDATE inbox SET state='sent' WHERE ref=?", (ref,))
        ctl.event(db, channel.agent, ref, "sent")
    checkpoint("after_send")
    ctl.transition(channel, ref, "sent", "confirmed")
    return FIXTURES[operation]


def _serve(root):
    ctl, sink = Control(root), Sink(root)

    def checkpoint(name):
        print(json.dumps({"checkpoint": name}), flush=True)
        if sys.stdin.readline() != "continue\n":
            raise Unavailable()

    for line in sys.stdin:
        try:
            agent, attempt, ref = json.loads(line)
            answer = dispatch(ctl, sink, Channel(agent, attempt), ref, checkpoint)
            reply = {"answer": answer}
        except Denied:
            reply = {"denied": True}
        except (Unavailable, sqlite3.Error, ValueError):
            reply = {"unavailable": True}
        print(json.dumps(reply), flush=True)


class Broker:
    """Private pipe owned by the trusted gateway. One synchronous request at a time."""

    def __init__(self, root):
        self.process = subprocess.Popen(
            [sys.executable, "-B", "-E", "-s", "-m", "trial.broker", str(root)],
            cwd=Path(__file__).resolve().parent.parent,
            env={},
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
        )

    def close(self):
        # A killed sender may leave a buffered checkpoint response in the pipe.
        with suppress(BrokenPipeError):
            self.process.stdin.close()
        self.process.stdout.close()
        try:
            self.process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait()

    def run(self, channel, ref, checkpoint):
        def write(message):
            self.process.stdin.write(message + "\n")
            self.process.stdin.flush()

        try:
            write(json.dumps([channel.agent, channel.attempt, ref]))
            while True:
                reply = json.loads(self.process.stdout.readline())
                if "checkpoint" not in reply:
                    break
                try:
                    checkpoint(reply["checkpoint"])
                except Exception:
                    write("abort")
                    self.process.stdout.readline()
                    raise
                write("continue")
        except (OSError, ValueError) as error:
            raise Unavailable() from error
        if "denied" in reply:
            raise Denied()
        if "answer" not in reply:
            raise Unavailable()
        return reply["answer"]


if __name__ == "__main__":
    _serve(sys.argv[1])
