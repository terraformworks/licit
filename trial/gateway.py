"""A deliberately small July MCP profile for the local synthetic trial."""

import json
import re
import sqlite3
import threading
from pathlib import Path
from uuid import uuid4

from .broker import Broker, Sink
from .control import Control
from .policy import STATUS, TOOLS, Denied, Unavailable

VERSION = "2026-07-28"
VERSION_KEY = "io.modelcontextprotocol/protocolVersion"
CAPABILITIES = "io.modelcontextprotocol/clientCapabilities"
MAX_LINE = 16 * 1024
PROFILE = ("tfw",)
CACHE = {"cacheScope": "private", "ttlMs": 0}


class Invalid(Exception):
    pass


def unique_fields(pairs):
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise Invalid()
    return fields


def finite_only(_):
    raise Invalid()


def failure(rpc_id, code, message, data=None):
    error = {"code": code, "message": message}
    if data is not None:
        error["data"] = data
    return {"jsonrpc": "2.0", "id": rpc_id, "error": error}


def content(**fields):
    return {
        "content": [{"type": "text", "text": json.dumps(fields)}],
        "structuredContent": fields,
        "isError": False,
    }


def valid_reference(value):
    return isinstance(value, str) and re.fullmatch("[0-9a-f]{32}", value)


class Gateway:
    """Fixture supervisor. Actor identity comes from the assigned pipe, never JSON."""

    def __init__(self, root, *, create=True):
        self.root = Path(root).resolve()
        self.control = Control.create(root) if create else Control(root)
        self.sink = Sink(root)
        if create:
            self.sink.initialize()
        self.broker = Broker(self.root)
        self.lock = threading.Lock()

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.broker.close()

    def launch(self, agent, profile=PROFILE):
        if profile != PROFILE:
            raise Denied()
        return self.control.launch(agent)

    def call(self, channel, params, checkpoint):
        if set(params) - {"_meta", "name", "arguments"}:
            raise Invalid()
        name, args = params.get("name"), params.get("arguments", {})
        if not isinstance(name, str) or not isinstance(args, dict):
            raise Invalid()
        if name == STATUS["name"]:
            if set(args) != {"reference"} or not valid_reference(args.get("reference")):
                raise Invalid()
            return content(status=self.control.status(channel, args["reference"]))
        if name not in self.control.list_tools(channel):
            raise Denied()
        tool = TOOLS[name]
        if set(args) != ({"target", "reference"} if tool.effect else {"target"}):
            raise Invalid()
        ref = args.get("reference") if tool.effect else uuid4().hex
        if not valid_reference(ref) or not isinstance(args["target"], str):
            raise Invalid()
        state = self.control.prepare(channel, name, args["target"], ref)
        if state != "ready":
            return content(reference=ref, status=self.control.status(channel, ref))
        with self.lock:
            answer = self.broker.run(channel, ref, checkpoint)
        # Do not expose the broker projection until the destination claims it.
        checkpoint("before_release")
        self.control.transition(channel, ref, "confirmed", "released")
        self.sink.observe(ref, "release")
        return content(reference=ref, status="released", answer=answer)

    def handle(self, channel, raw, *, profile=PROFILE, checkpoint=lambda _: None):
        """Handle one line. Profile and test interruption hooks are supervisor inputs."""
        rpc_id = None
        try:
            if len(raw) > MAX_LINE:
                raise Invalid()
            obj = json.loads(raw, object_pairs_hook=unique_fields, parse_constant=finite_only)
            if not isinstance(obj, dict) or obj.get("jsonrpc") != "2.0":
                return failure(None, -32600, "Invalid request")
            method = obj.get("method")
            if "id" not in obj and isinstance(method, str) and method.startswith("notifications/"):
                return None
            if (
                not isinstance(method, str)
                or type(obj.get("id")) not in (str, int)
                or set(obj) - {"jsonrpc", "id", "method", "params"}
            ):
                return failure(None, -32600, "Invalid request")
            rpc_id = obj["id"]
            if isinstance(rpc_id, int) and abs(rpc_id) > 2**53 - 1:
                return failure(None, -32600, "Invalid request")
            params = obj.get("params")
            meta = params.get("_meta") if isinstance(params, dict) else None
            if (
                not isinstance(meta, dict)
                or not isinstance(meta.get(VERSION_KEY), str)
                or not isinstance(meta.get(CAPABILITIES), dict)
            ):
                raise Invalid()
            if meta[VERSION_KEY] != VERSION:
                return failure(
                    rpc_id,
                    -32022,
                    "Unsupported protocol version",
                    {"supported": [VERSION], "requested": meta[VERSION_KEY]},
                )
            if profile != PROFILE:
                self.control.change("agent:" + channel.agent, active=False)
                raise Denied()
            self.control.renew(channel)
            if method != "tools/call" and set(params) != {"_meta"}:
                raise Invalid()
            if method == "tools/call":
                result = self.call(channel, params, checkpoint)
            else:
                names = self.control.list_tools(channel)
                if method == "tools/list":
                    tools = [TOOLS[n].schema(n) for n in names] + [STATUS]
                    result = {**CACHE, "tools": tools}
                elif method == "server/discover":
                    info = {"name": "tfw-synthetic", "version": "0.1.0"}
                    result = {
                        **CACHE,
                        "supportedVersions": [VERSION],
                        "capabilities": {"tools": {}},
                        "_meta": {"io.modelcontextprotocol/serverInfo": info},
                    }
                elif method == "ping":
                    result = {}
                else:
                    return failure(rpc_id, -32601, "Method not found")
            return {"jsonrpc": "2.0", "id": rpc_id, "result": {"resultType": "complete", **result}}
        except (json.JSONDecodeError, UnicodeError, RecursionError, ValueError):
            return failure(None, -32700, "Parse error")
        except Invalid:
            return failure(rpc_id, -32602, "Invalid params")
        except Denied:
            try:
                with self.control.transaction() as db:
                    self.control.event(db, channel.agent, None, "denied")
            except Unavailable:
                return failure(rpc_id, -32603, "Unavailable")
            return failure(rpc_id, -32602, "Unavailable operation")
        except (Unavailable, sqlite3.Error, OSError):
            return failure(rpc_id, -32603, "Unavailable")


def serve(gateway, channel, reader, writer):
    """Newline-delimited JSON-RPC. No network listeners or environment secrets."""
    while line := reader.readline(MAX_LINE + 1):
        if len(line) > MAX_LINE:
            while line and not line.endswith(b"\n"):
                line = reader.readline(MAX_LINE + 1)
            reply = failure(None, -32600, "Invalid request")
        else:
            reply = gateway.handle(channel, line)
        if reply is not None:
            writer.write(json.dumps(reply) + "\n")
            writer.flush()
