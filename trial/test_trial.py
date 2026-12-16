"""Synthetic acceptance tests for the managed gateway, J7 and J8."""

import io
import json
import select
import shutil
import socket
import subprocess
import sys
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from uuid import uuid4

from trial.control import Channel, Control
from trial.gateway import CAPABILITIES, MAX_LINE, VERSION, VERSION_KEY, Gateway, serve
from trial.launcher import ManagedAgent, active_seconds
from trial.policy import Denied, Unavailable


def request(method, params=None, rpc_id=1):
    meta = {VERSION_KEY: VERSION, CAPABILITIES: {}}
    return json.dumps(
        {
            "id": rpc_id,
            "jsonrpc": "2.0",
            "method": method,
            "params": {"_meta": meta, **(params or {})},
        }
    )


def call(name="handbook_read", target="welcome", ref=None, rpc_id=1):
    arguments = {"target": target}
    if ref is not None:
        arguments["reference"] = ref
    return request("tools/call", {"name": name, "arguments": arguments}, rpc_id)


def at(point, action):
    def hook(name):
        if name == point:
            action()

    return hook


def lost():
    raise Unavailable()


class Trial(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.g = self.enterContext(Gateway(self.root))
        self.ctl = self.g.control
        self.a = self.g.launch("ivy-1")
        self.sibling = self.g.launch("ivy-2")
        self.b = self.g.launch("kit-1")

    def counts(self, ref=None):
        return self.g.sink.counts(ref)

    def allowed(self, channel, msg):
        response = self.g.handle(channel, msg)
        self.assertIn("result", response)
        return response["result"]

    def denied(self, channel, msg, **kwargs):
        response = self.g.handle(channel, msg, **kwargs)
        self.assertIn("error", response)
        return response["error"]

    def pending(self):
        ref = uuid4().hex
        msg = call("fixture_ack", "alpha", ref)
        result = self.allowed(self.a, msg)["structuredContent"]
        self.assertEqual(result, {"reference": ref, "status": "pending"})
        return ref, msg

    def approved(self):
        ref, msg = self.pending()
        self.ctl.approve_fixture(self.a, ref, "alpha")
        return ref, msg

    def test_wire_subprocess(self):
        lines = [
            request("server/discover"),
            request("tools/list", rpc_id=2),
            call(rpc_id=3),
            call("finance_read", "forecast", rpc_id=4),
        ]
        result = subprocess.run(
            [sys.executable, "-m", "trial", "serve"],
            input="\n".join(lines) + "\n",
            capture_output=True,
            text=True,
            check=True,
            cwd=Path(__file__).resolve().parent.parent,
            timeout=10,
        )
        self.assertEqual(result.stderr, "")
        discovery, listing, ok, denied = map(json.loads, result.stdout.splitlines())
        self.assertEqual(discovery["result"]["supportedVersions"], [VERSION])
        self.assertEqual(listing["result"]["cacheScope"], "private")
        self.assertEqual(listing["result"]["ttlMs"], 0)
        self.assertNotIn("finance", str(listing))
        self.assertEqual(ok["result"]["resultType"], "complete")
        self.assertEqual(denied["error"]["code"], -32602)

    def test_bad_wire_and_oversized_frames_do_not_dispatch(self):
        bad = json.loads(call())
        del bad["id"]
        for msg in [
            json.dumps(bad),
            call().replace('"target":', '"target":"extra","target":'),
            request("tools/call", {"_meta": {}}),
            "null",
            "{",
            "[]",
            call().replace('"welcome"', "NaN"),
            request("initialize"),
            request(
                "tools/call",
                {"name": "handbook_read", "arguments": {"target": "welcome", "account": "ivy"}},
            ),
        ]:
            self.denied(self.b, msg)
        bad_version = self.denied(self.b, call().replace(VERSION, "2025-11-25"))
        self.assertEqual(bad_version["code"], -32022)
        stream = io.BytesIO(
            b" " * (MAX_LINE + 10) + call().encode() + b"\n" + request("ping").encode() + b"\n"
        )
        replies = io.StringIO()
        serve(self.g, self.b, stream, replies)
        first, second = map(json.loads, replies.getvalue().splitlines())
        self.assertIn("error", first)
        self.assertIn("result", second)
        self.assertEqual(self.counts(), (0, 0, 0))

    def test_j7_live_filter_and_identical_request(self):
        msg = call("finance_read", "forecast")
        forbidden = self.denied(self.b, msg)
        self.assertEqual(forbidden, self.denied(self.b, call("invented")))
        self.assertEqual(self.counts(), (0, 0, 0))
        self.allowed(self.a, msg)
        self.assertEqual(self.counts(), (1, 1, 1))
        self.assertNotIn("bulletin_read", self.ctl.list_tools(self.b))
        self.ctl.change("tool:bulletin_read", active=True)
        self.allowed(self.b, call("bulletin_read", "latest"))
        self.assertIn("bulletin_read", self.ctl.list_tools(self.g.launch("kit-1")))

    def test_j7_changed_slot_or_supplied_owner_cannot_select_the_account(self):
        for key in ("owner", "slot", "agent", "endpoint", "grant"):
            args = {"target": "welcome", key: "fixture-private-marker"}
            msg = request("tools/call", {"name": "handbook_read", "arguments": args})
            self.assertNotIn("fixture-private-marker", str(self.denied(self.a, msg)))
        self.ctl.change("slot:wiki", active=False)
        self.denied(self.a, call())
        self.assertNotIn("handbook_read", self.ctl.list_tools(self.a))
        self.assertNotIn("fixture-private-marker", str(self.ctl.audit()))
        self.assertEqual(self.counts(), (0, 0, 0))

    def test_j7_queue_cannot_outlive_its_channel(self):
        def replace():
            self.g.launch("ivy-1")

        self.denied(self.a, call(), checkpoint=at("before_lookup", replace))
        self.assertEqual(self.counts(), (0, 0, 0))
        self.allowed(self.sibling, call())

    def test_j7_runtime_drift_and_direct_route(self):
        # Observe the local sink independently of the client's own denial report.
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            for agent in ("ivy-1", "ivy-2", "kit-1"):
                worker = self.enterContext(ManagedAgent(self.g, agent))
                self.assertTrue(worker.direct_probe(listener.getsockname()[1]))
                self.assertIn("result", worker.request("handbook_read", {"target": "welcome"}))
                worker.profile += ("unapproved",)
                self.assertIn("error", worker.request("handbook_read", {"target": "welcome"}))
                self.assertTrue(worker.direct_probe(listener.getsockname()[1]))
                with self.assertRaises(Denied):
                    self.g.launch(agent)
            self.assertEqual(select.select([listener], [], [], 0.05)[0], [])
        self.assertEqual(self.counts(), (3, 3, 3))

    def test_j7_channels_stops_and_replacement(self):
        independent = Control(self.root)
        self.denied(Channel(self.a.agent, self.sibling.attempt), call())
        self.denied(Channel(self.sibling.agent, self.a.attempt), call())
        self.assertEqual(self.counts(), (0, 0, 0))
        independent.change("agent:ivy-1", active=False)
        self.denied(self.a, call())
        self.allowed(self.sibling, call())
        self.allowed(self.b, call())
        independent.change("person:ivy", active=False)
        self.denied(self.sibling, call())
        with self.assertRaises(Denied):
            self.g.launch("ivy-2")
        self.allowed(self.b, call())
        independent.change("person:ivy", active=True)
        self.denied(self.sibling, call())
        self.allowed(self.g.launch("ivy-2"), call())
        self.assertEqual(self.counts(), (4, 4, 4))

    def test_j7_grant_withdrawal_is_not_person_denial(self):
        msg = call("finance_read", "forecast")
        self.denied(
            self.a,
            msg,
            checkpoint=at(
                "before_lookup", lambda: self.ctl.change("grant:ivy:finance-team", active=False)
            ),
        )
        self.assertEqual(self.counts(), (0, 0, 0))
        self.allowed(self.a, msg)  # A fresh request can use Ivy's separate individual grant.
        self.ctl.change("grant:ivy:individual", active=False)
        self.denied(self.a, msg)
        self.assertEqual(self.counts(), (1, 1, 1))

    def test_j7_metering(self):
        spans = [("ivy-1", 0, 2700), ("ivy-1", 20, 50), ("ivy-2", 0, 2700)]
        self.assertEqual(active_seconds(spans + spans), 5400)
        self.assertEqual(active_seconds([("a", 0, 30), ("a", 20, 50), ("b", 30, 60)]), 80)
        self.assertIsNone(active_seconds([(None, 0, 2700)]))

    def test_j7_recovery_and_single_renewal(self):
        with self.ctl.transaction() as db:
            db.execute("UPDATE channels SET until_ns=0 WHERE agent=?", (self.a.agent,))
        with ThreadPoolExecutor(max_workers=4) as pool:
            results = list(
                pool.map(lambda _: self.g.handle(self.a, request("tools/list")), range(12))
            )
        self.assertTrue(all("result" in response for response in results))
        self.assertEqual(sum(e["kind"] == "renewed" for e in self.ctl.audit()), 1)
        offline = self.ctl.witness.with_suffix(".offline")
        self.ctl.witness.rename(offline)
        self.denied(self.a, call())
        self.assertFalse(self.ctl.witness.exists())
        offline.rename(self.ctl.witness)
        self.allowed(self.a, call())
        self.assertEqual(self.counts(), (1, 1, 1))

    def test_j8_proof_must_match_actor_intent_and_attempt(self):
        ref, msg = self.pending()
        for actor, target in [(self.b, "alpha"), (self.a, "beta"), (self.sibling, "alpha")]:
            with self.assertRaises(Denied):
                self.ctl.approve_fixture(actor, ref, target)
        self.ctl.approve_fixture(self.a, ref, "alpha")
        self.denied(self.a, call("fixture_ack", "beta", ref))
        self.denied(self.sibling, msg)
        self.denied(self.a, call("admin_promote", "ivy"))
        self.denied(self.a, call("replace_verifier", "password"))
        self.g.launch("ivy-1")
        self.denied(self.a, msg)
        self.assertEqual(self.counts(), (0, 0, 0))

    def test_j8_approval_expires(self):
        _, msg = self.approved()
        with patch("trial.control.time.time_ns", return_value=4_000_000_000_000_000_000):
            self.assertEqual(self.allowed(self.a, msg)["structuredContent"]["status"], "expired")
        self.assertEqual(self.counts(), (0, 0, 0))

    def test_j8_retry_after_restart_is_status_only(self):
        ref, msg = self.approved()
        self.allowed(self.a, msg)
        with Gateway(self.root, create=False) as restarted:
            new = restarted.launch("ivy-1")
            reply = restarted.handle(new, call("fixture_ack", "alpha", ref, rpc_id=67))
            self.assertEqual(
                reply["result"]["structuredContent"], {"reference": ref, "status": "released"}
            )
        self.assertEqual(self.counts(ref), (1, 1, 1))
        self.assertEqual(sum(e["kind"] == "reserved" for e in self.ctl.audit()), 1)

    def test_j8_restoring_matching_stale_copies_cannot_revive_authority(self):
        ref, msg = self.approved()
        files = (self.ctl.live, self.ctl.witness)
        for path in files:
            shutil.copyfile(path, path.with_suffix(".old"))
        self.allowed(self.a, msg)
        self.ctl.change("agent:ivy-1", active=False)
        for path in files:
            shutil.copyfile(path.with_suffix(".old"), path)
        with Gateway(self.root, create=False) as restarted:
            self.assertIn("error", restarted.handle(self.a, msg))
            with self.assertRaises(Unavailable):
                restarted.launch("ivy-1")
        self.assertEqual(self.counts(ref), (1, 1, 1))

    def test_j8_broker_crash_after_handoff(self):
        ref, msg = self.approved()

        def crash():
            self.g.broker.process.kill()
            self.g.broker.process.wait(timeout=3)

        self.denied(self.a, msg, checkpoint=at("after_send", crash))
        with Gateway(self.root, create=False) as restarted:
            actor = restarted.launch("ivy-1")
            result = restarted.handle(actor, msg)["result"]["structuredContent"]
            self.assertEqual(result, {"reference": ref, "status": "unknown"})
        self.assertEqual(self.counts(ref), (1, 1, 0))

    def test_j8_racing_approved_requests_never_double_send(self):
        ref, msg = self.approved()
        with ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(lambda _: self.g.handle(self.a, msg), range(4)))
        self.assertEqual(sum("answer" in str(r) for r in results), 1)
        self.assertEqual(self.counts(ref), (1, 1, 1))

    def test_j8_lost_consume_is_not_permission(self):
        ref, msg = self.approved()
        self.denied(self.a, msg, checkpoint=at("after_consume", lost))
        self.assertEqual(self.allowed(self.a, msg)["structuredContent"]["status"], "unknown")
        self.ctl.change("person:ivy", active=False)
        self.denied(self.a, msg)
        self.assertEqual(self.counts(ref), (1, 0, 0))

    def test_j8_provider_receipt_lost(self):
        ref, msg = self.approved()
        self.denied(self.a, msg, checkpoint=at("after_send", lost))
        self.assertEqual(self.allowed(self.a, msg)["structuredContent"]["status"], "unknown")
        status = request("tools/call", {"name": "receipt_status", "arguments": {"reference": ref}})
        self.denied(self.b, status)
        self.assertEqual(self.counts(ref), (1, 1, 0))

    def test_j8_interrupted_stop_and_stale_snapshot(self):
        for fault in ("live", "mirror"):
            with self.subTest(fault=fault), TemporaryDirectory() as root, Gateway(root) as g:
                a = g.launch("ivy-1")
                copy = Path(root) / "old.sqlite"
                shutil.copyfile(g.control.live, copy)
                with self.assertRaises(Unavailable):
                    g.control.change("person:ivy", active=False, fault=fault)
                self.assertIn("error", g.handle(a, call()))
                shutil.copyfile(copy, g.control.live)
                with self.assertRaises(Unavailable):
                    g.launch("ivy-1")

    def test_j8_revoke_at_each_boundary(self):
        for point, expected in [
            ("before_lookup", (0, 0, 0)),
            ("before_proof", (1, 0, 0)),
            ("after_consume", (1, 0, 0)),
            ("before_release", (1, 1, 0)),
        ]:
            with self.subTest(point=point):
                self.ctl.change("person:ivy", active=True)
                a = self.g.launch("ivy-1")
                ref = uuid4().hex
                msg = call("fixture_ack", "alpha", ref)
                self.allowed(a, msg)
                self.ctl.approve_fixture(a, ref, "alpha")
                self.denied(
                    a,
                    msg,
                    checkpoint=at(point, lambda: self.ctl.change("person:ivy", active=False)),
                )
                self.assertEqual(self.counts(ref), expected)

    def test_j8_rotate_after_lookup(self):
        self.denied(
            self.a,
            call(),
            checkpoint=at("before_proof", lambda: self.ctl.change("slot:wiki", active=True)),
        )
        self.assertEqual(self.counts(), (1, 0, 0))
        self.allowed(self.a, call())
        self.assertEqual(self.counts(), (2, 1, 1))

    def test_j8_restricted_context_survives_handover(self):
        ref, msg = self.approved()
        self.allowed(self.a, call("finance_read", "forecast"))
        successor = self.g.launch("ivy-1")
        self.denied(successor, call())
        self.denied(successor, msg)
        self.denied(successor, call("external_search"))
        self.denied(
            self.b,
            request("tools/call", {"name": "receipt_status", "arguments": {"reference": ref}}),
        )
        self.assertEqual(self.counts(), (1, 1, 1))

    def test_j8_proof_interruption(self):
        for point in ("before_proof", "after_proof"):
            with self.subTest(point=point):
                ref, msg = self.approved()
                self.denied(self.a, msg, checkpoint=at(point, lost))
                with self.assertRaises(Denied):
                    self.ctl.approve_fixture(self.a, ref, "alpha")
                self.assertEqual(
                    self.allowed(self.a, msg)["structuredContent"]["status"], "unknown"
                )
                self.assertEqual(self.counts(ref), (1, 0, 0))

    def test_j8_disconnected_release_and_release_before_stop(self):
        ref, msg = self.approved()
        self.allowed(self.a, msg)
        self.ctl.change("agent:ivy-1", active=False)
        self.denied(self.a, msg)
        self.assertEqual(self.counts(ref), (1, 1, 1))
        self.denied(
            self.b,
            call(),
            checkpoint=at("before_release", lambda: self.ctl.change("control", active=False)),
        )
        self.denied(self.b, call())
        self.ctl.change("control", active=True)
        self.denied(self.b, call())
        self.assertEqual(self.counts(), (2, 2, 1))
