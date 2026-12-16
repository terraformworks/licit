"""One dedicated pipe and restricted fixture process per independent attempt."""

import json
import shutil
import subprocess
from contextlib import ExitStack
from pathlib import Path
from tempfile import TemporaryDirectory

from .gateway import MAX_LINE
from .policy import Unavailable


class ManagedAgent:
    def __init__(self, gateway, agent):
        self.gateway = gateway
        self.resources = ExitStack()
        node = shutil.which("node")
        if not node:
            raise RuntimeError("The synthetic client needs Node 26+.")
        with self.resources as stack:
            home = stack.enter_context(TemporaryDirectory())
            self.worker = stack.enter_context(
                subprocess.Popen(
                    [node, "--permission", str(Path(__file__).with_name("agent.mjs").resolve())],
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    text=True,
                    cwd=home,
                    env={"HOME": home},
                )
            )
            stack.callback(self.worker.stdin.close)
            banner = self._line()
            if not banner:
                raise RuntimeError("A restricted Node 26+ client is required.")
            info = json.loads(banner)
            self.profile = tuple(info["entries"])
            self.runtime = info["runtime"]
            self.channel = gateway.launch(agent, self.profile)
            self.resources = stack.pop_all()

    def _line(self, command=None):
        if command is not None:
            self.worker.stdin.write(json.dumps(command) + "\n")
            self.worker.stdin.flush()
        return self.worker.stdout.readline(MAX_LINE + 1)

    def request(self, name=None, args=None):
        # The worker supplies a message. The identity comes from its pipe.
        raw = self._line({"name": name, "args": args})
        if not raw:
            raise Unavailable()
        reply = self.gateway.handle(self.channel, raw, profile=self.profile)
        if not reply or json.loads(self._line(reply)) != {"received": reply["id"]}:
            raise Unavailable()
        return reply

    def direct_probe(self, port):
        return json.loads(self._line({"probePort": port}))["blocked"]

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.resources.close()


def active_seconds(intervals):
    """Union authenticated work spans by independent agent. No inference from RPC time."""
    grouped = {}
    for agent, start, end in intervals:
        if agent is None:
            return None
        if start < 0 or start > end:
            raise ValueError("Invalid fixture interval")
        grouped.setdefault(agent, []).append((start, end))
    total = 0
    for spans in grouped.values():
        until = 0
        for start, end in sorted(spans):
            total += max(0, end - max(start, until))
            until = max(until, end)
    return total
