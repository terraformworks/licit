"""Run the repeatable demonstration or expose a synthetic-only stdio endpoint."""

import argparse
import sys
from contextlib import ExitStack
from tempfile import TemporaryDirectory
from uuid import uuid4

from .gateway import Gateway, serve
from .launcher import ManagedAgent
from .policy import PEOPLE


def demo(gateway):
    with ExitStack() as stack:
        first, sibling, other = [
            stack.enter_context(ManagedAgent(gateway, name)) for name in PEOPLE
        ]
        print(f"tfw  ·  synthetic only  ·  {first.runtime} restricted clients")
        for client in (first, sibling, other):
            tools = client.request()["result"]["tools"]
            print(client.channel.agent, "sees", ", ".join(t["name"] for t in tools))
        inquiry = {"target": "forecast"}
        print(
            "ivy-1", first.request("finance_read", inquiry)["result"]["structuredContent"]["answer"]
        )
        if "error" not in other.request("finance_read", inquiry):
            raise RuntimeError("Unexpected access")
        print("kit-1 denied the identical request")
        ref = uuid4().hex
        action = {"target": "alpha", "reference": ref}
        pending = sibling.request("fixture_ack", action)["result"]["structuredContent"]
        if pending["status"] != "pending":
            raise RuntimeError("Approval missing")
        gateway.control.approve_fixture(sibling.channel, ref, "alpha")
        sibling.request("fixture_ack", action)  # Simulate a caller discarding its first reply.
        retry = sibling.request("fixture_ack", action)["result"]["structuredContent"]
        counts = gateway.sink.counts(ref)
        if retry["status"] != "released" or counts != (1, 1, 1) or "answer" in retry:
            raise RuntimeError("Unexpected replay")
        print("Approved acknowledgement retried  ·  1 lookup, 1 send, 1 release")
        for scope in ("agent:ivy-1", "person:ivy"):
            gateway.control.change(scope, active=False)
            running = [c.channel.agent for c in (first, sibling, other) if "result" in c.request()]
            print(f"Stopped {scope}  ·  still allowed: {', '.join(running)}")
        print("Masked events recorded:", len(gateway.control.audit()))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", nargs="?", choices=("demo", "serve"), default="demo")
    args = parser.parse_args()
    with TemporaryDirectory(prefix="tfw-fixture-") as root, Gateway(root) as gateway:
        if args.mode == "serve":
            serve(gateway, gateway.launch("kit-1"), sys.stdin.buffer, sys.stdout)
        else:
            demo(gateway)


if __name__ == "__main__":
    main()
