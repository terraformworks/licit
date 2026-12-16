"""The Node `licit` client (`cli/licit.mjs`) against the real local stack.

Inferred · Node CLI builder (Claude Opus 5.5), 16 Dec 2026.

Starts broker, relay, front and console through `licit.dev.start()` (as
`test_v0_e2e.py` does, reusing its helpers), claims the owner and adds a shared
`github` tool backed by the fake provider. Then, with the Node client and a temp
`LICIT_HOME`: `login` (approved through the console API while it polls),
`whoami`, `tools`, one GitHub read, a made-up command (same refusal and exit
code as the Python client), `licit mcp` over stdio, a key file other users can
read (refused), and the Python client on the same `LICIT_HOME` (same files, same
output). The private key must appear in no output. Steps run in order; a step
whose earlier step failed is skipped with the reason.
"""

from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

from licit.tests import test_v0_e2e as e2e

GATEWAY = e2e.GATEWAY
NODE_CLI = GATEWAY / "cli" / "licit.mjs"
REPO = e2e.REPO


def _node() -> tuple[str | None, str]:
    node = shutil.which("node")
    if node is None:
        return None, "`node` is not on the PATH"
    try:
        version = subprocess.run([node, "--version"], capture_output=True, text=True, timeout=10).stdout.strip()
        major = int(version.lstrip("v").split(".")[0])
    except (OSError, ValueError, subprocess.SubprocessError):
        return None, "`node --version` did not answer"
    if major < 20:
        return None, f"Node {version} is older than 20"
    return node, version


NODE, NODE_WHY = _node()


@unittest.skipIf(NODE is None, f"Node 20+ needed: {NODE_WHY}")
@unittest.skipIf(e2e.MISSING, f"v0 modules not present yet: {', '.join(e2e.MISSING)}")
class NodeCliEndToEnd(unittest.TestCase):
    devrun = None

    @classmethod
    def setUpClass(cls) -> None:
        from licit import dev

        cls.t0 = time.monotonic()
        cls.tmp = Path(tempfile.mkdtemp(prefix="licit-node-"))
        cls.home = cls.tmp / "home"
        cls.agent_home = cls.tmp / "agent"
        cls.cfg_path, cls.cfg, cls.owner_token, _ = dev.prepare(cls.home, any_ports=True)
        cls.seen: list[bytes] = []
        cls.done: set[str] = set()
        try:
            cls.devrun = dev.start(cls.home, cfg_path=cls.cfg_path, fake_providers=True, health_timeout=25)
        except dev.DevError as exc:
            shutil.rmtree(cls.tmp, ignore_errors=True)
            raise unittest.SkipTest(f"licit.dev could not start the v0 processes: {exc}") from None
        try:
            cls.origin = cls.cfg.public_origin
            cls.owner = e2e.Client(cls.cfg.console_port, cls.seen)
            cls._setup_owner_and_tool()
        except BaseException:
            cls.tearDownClass()
            raise

    @classmethod
    def _setup_owner_and_tool(cls) -> None:
        def ok(method: str, path: str, body: dict | None = None) -> dict:
            status, reply = cls.owner.call(method, path, body)
            if status != 200:
                raise AssertionError(f"{method} {path} answered {status}: {reply}")
            return reply

        ok("POST", "/api/claim", {"token": cls.owner_token, "email": "founder@example.com",
                                  "name": "Fay Founder", "password": "fake-pass-founder-123"})
        cls.owner.load_csrf()
        ok("POST", "/api/tools", {"connector": "github", "name": "github", "scope": "shared",
                                  "workspace": "acme", "resources": [REPO]})
        ok("POST", "/api/tools/github/key", {"value": e2e.FAKE_KEY})

    @classmethod
    def tearDownClass(cls) -> None:
        if cls.devrun is not None:
            cls.devrun.stop()
            cls.devrun = None
        shutil.rmtree(cls.tmp, ignore_errors=True)

    # ------------------------------------------------------------ helpers

    def needs(self, *steps: str) -> None:
        for s in steps:
            if s not in self.done:
                self.skipTest(f"needs step '{s}', which did not pass")

    def mark(self, step: str) -> None:
        type(self).done.add(step)

    def env(self) -> dict[str, str]:
        return dict(os.environ, LICIT_HOME=str(self.agent_home), PYTHONPATH=str(GATEWAY))

    def node(self, *args: str, stdin: str | None = None, timeout: float = 30) -> subprocess.CompletedProcess:
        p = subprocess.run([NODE, str(NODE_CLI), *args], cwd=GATEWAY, env=self.env(), input=stdin,
                           capture_output=True, text=True, timeout=timeout)
        self.seen.append((p.stdout + p.stderr).encode())
        return p

    def python(self, *args: str, stdin: str | None = None, timeout: float = 30) -> subprocess.CompletedProcess:
        p = subprocess.run([sys.executable, "-m", "licit.cli", *args], cwd=GATEWAY, env=self.env(), input=stdin,
                           capture_output=True, text=True, timeout=timeout)
        self.seen.append((p.stdout + p.stderr).encode())
        return p

    # ------------------------------------------------------------ steps

    def test_01_login(self) -> None:
        proc = subprocess.Popen(
            [NODE, str(NODE_CLI), "login", "--url", self.origin, "--label", "node-laptop",
             "--poll-interval", "0.3", "--timeout", "30"],
            cwd=GATEWAY, env=self.env(), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        out = err = ""
        try:
            code = None
            deadline = time.monotonic() + 15
            while code is None and time.monotonic() < deadline:
                line = proc.stderr.readline()
                if not line:
                    break
                err += line
                if line.startswith("Pairing code:"):
                    code = line.split(":", 1)[1].strip()
            if code is None:
                proc.kill()
                o, e = proc.communicate(timeout=5)
                self.fail(f"node licit login printed no pairing code: {out}{o} {err}{e}")
            pending = self.owner.call("GET", "/api/agents")[1]["pending"]
            self.assertTrue(any(p["label"] == "node-laptop" for p in pending), pending)
            status, reply = self.owner.call("POST", "/api/pairings/approve", {"code": code, "name": "nodebox"})
            self.assertEqual(status, 200, reply)
            o, e = proc.communicate(timeout=20)
            out, err = out + o, err + e
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.communicate()
        self.seen.append((out + err).encode())
        self.assertEqual(proc.returncode, 0, f"node licit login failed: {err}")
        reply = json.loads(out)
        self.assertEqual(list(reply), ["ok", "approved", "device_id", "url", "label"])
        self.assertTrue(reply["approved"])

        # Same files and modes as the Python client writes.
        key_file, cfg_file = self.agent_home / "device.key", self.agent_home / "config.json"
        self.assertEqual(stat.S_IMODE(self.agent_home.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(key_file.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(cfg_file.stat().st_mode), 0o600)
        seed_line = key_file.read_text("ascii")
        self.assertRegex(seed_line, r"^[0-9a-f]{64}\n$")
        cfg = json.loads(cfg_file.read_text())
        self.assertEqual(cfg_file.read_bytes(), (json.dumps(cfg, separators=(",", ":"), sort_keys=True) + "\n").encode())
        self.assertEqual(cfg, {"url": self.origin, "device_id": reply["device_id"], "label": "node-laptop"})

        # The bare-address form parses, and a second login is refused.
        p = self.node("login", self.origin)
        self.assertEqual(p.returncode, 2, p.stderr)
        self.assertEqual(json.loads(p.stderr)["code"], "already_logged_in")
        self.mark("pair")

    def test_02_whoami(self) -> None:
        self.needs("pair")
        # On 16 Dec 2026 the v0 front has no `gateway_whoami` tool, so it answers
        # "Unavailable operation" (exit 4). Whatever it answers, both clients must agree.
        p, py_p = self.node("whoami"), self.python("whoami")
        self.assertIn(p.returncode, (0, 4), p.stderr)
        self.assertEqual((p.returncode, p.stdout, p.stderr), (py_p.returncode, py_p.stdout, py_p.stderr))

    def test_03_tools_and_github_read(self) -> None:
        self.needs("pair")
        deadline = time.monotonic() + 20  # the front refreshes broker connections every 15 s
        listed = ""
        while time.monotonic() < deadline:
            p = self.node("tools")
            self.assertEqual(p.returncode, 0, f"node licit tools failed: {p.stderr}")
            listed = p.stdout
            if "github" in listed:
                break
            time.sleep(1.0)
        self.assertIn("github", listed, f"github never appeared in `licit tools`: {listed}")
        p = self.node("github", "repo", "read", REPO)
        self.assertEqual(p.returncode, 0, f"GitHub read failed: {p.stdout} {p.stderr}")
        self.assertIn(REPO, p.stdout)
        # --pretty and --fields behave like the Python client.
        args = ("github", "repo", "read", REPO, "--fields", "full_name", "--pretty")
        node_p, py_p = self.node(*args), self.python(*args)
        self.assertEqual((node_p.returncode, node_p.stdout), (py_p.returncode, py_p.stdout))
        self.mark("read")

    def test_04_made_up_command(self) -> None:
        self.needs("pair")
        node_p = self.node("frobnicate", "widgets", "--now")
        py_p = self.python("frobnicate", "widgets", "--now")
        self.assertNotEqual(node_p.returncode, 0)
        self.assertEqual((node_p.returncode, node_p.stdout, node_p.stderr),
                         (py_p.returncode, py_p.stdout, py_p.stderr))
        # Refused before sending: shell syntax.
        node_p, py_p = self.node("tools", "|", "sh"), self.python("tools", "|", "sh")
        self.assertEqual((node_p.returncode, node_p.stderr), (2, py_p.stderr))

    def test_05_mcp_stdio(self) -> None:
        self.needs("read")
        lines = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize",
             "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                        "clientInfo": {"name": "test", "version": "0"}}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
             "params": {"name": "licit", "arguments": {"command": f"github repo read {REPO}"}}},
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call",
             "params": {"name": "licit", "arguments": {"command": "tools", "user": "someone-else"}}},
        ]
        stdin = "".join(json.dumps(m) + "\n" for m in lines) + "not json\n"
        p = self.node("mcp", stdin=stdin)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(p.stderr, "")
        replies = [json.loads(line) for line in p.stdout.splitlines()]
        self.assertEqual([r.get("id") for r in replies], [1, 2, 3, 4, None])
        self.assertEqual(replies[0]["result"]["protocolVersion"], "2025-06-18")
        self.assertEqual(replies[0]["result"]["serverInfo"]["name"], "licit")
        self.assertIn("licit", [t["name"] for t in replies[1]["result"]["tools"]])
        self.assertFalse(replies[2]["result"].get("isError"), replies[2])
        self.assertIn(REPO, json.dumps(replies[2]["result"]))
        self.assertEqual(replies[3]["error"]["code"], -32602)
        self.assertEqual(replies[4]["error"]["code"], -32700)
        # The Python bridge answers the same lines with the same bytes.
        py_p = self.python("mcp", stdin=stdin)
        self.assertEqual(p.stdout, py_p.stdout)

    def test_06_open_key_file_is_refused(self) -> None:
        self.needs("pair")
        key_file = self.agent_home / "device.key"
        os.chmod(key_file, 0o644)
        try:
            p = self.node("tools")
        finally:
            os.chmod(key_file, 0o600)
        self.assertEqual(p.returncode, 3)
        err = json.loads(p.stderr)
        self.assertEqual(err["code"], "bad_key_permissions")
        self.assertIn(str(key_file), err["message"])
        self.assertIn("chmod 600", err["message"])

    def test_07_python_client_reads_node_files(self) -> None:
        self.needs("read")
        node_p, py_p = self.node("tools"), self.python("tools")
        self.assertEqual(py_p.returncode, 0, py_p.stderr)
        self.assertEqual(node_p.stdout, py_p.stdout)
        py_p = self.python("github", "repo", "read", REPO)
        self.assertEqual(py_p.returncode, 0, py_p.stderr)
        self.assertIn(REPO, py_p.stdout)

    def test_08_key_never_printed_then_logout(self) -> None:
        self.needs("pair")
        seed_hex = (self.agent_home / "device.key").read_text("ascii").strip()
        seed = bytes.fromhex(seed_hex)
        import base64

        forms = {seed_hex, seed_hex.upper(), base64.b64encode(seed).decode(),
                 base64.urlsafe_b64encode(seed).decode().rstrip("=")}
        for raw in self.seen:
            text = raw.decode("utf-8", "replace")
            for form in forms:
                self.assertNotIn(form, text, "the private key appeared in an output")
        p = self.node("logout")
        self.assertEqual((p.returncode, json.loads(p.stdout)), (0, {"ok": True, "logged_out": True, "removed": True}))
        self.assertFalse((self.agent_home / "device.key").exists())
        p = self.node("tools")
        self.assertEqual(p.returncode, 3)
        self.assertLess(time.monotonic() - self.t0, 75)


if __name__ == "__main__":
    unittest.main()
