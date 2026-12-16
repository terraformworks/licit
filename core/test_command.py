"""Unit tests for `core/command.py` and the compact `tfw` tool in `core/mcp.py`.

Inferred · CLI / command builder, 15 Dec 2026 (decisions A-31, A-32, A-33).
Pure offline tests: zero I/O, zero network, zero subprocesses.
"""

from __future__ import annotations

import json
import unittest
from typing import Any

from connectors.base import Grant, Operation
from core.command import (
    TFW_TOOL_NAME,
    UNAVAILABLE_ERROR_DATA,
    CommandError,
    DiscoveryResult,
    ParsedToolCall,
    apply_output_shaping,
    encode_command_argv,
    parse_command,
    split_command,
    validate_argv,
)
from core.control import MemoryControlStore
from core.mcp import (
    COMPACT_PROFILE,
    PROFILE_META_KEY,
    Gateway,
    StaticCatalog,
    StaticCatalogEntry,
    tfw_tool_schema,
)
from trial.gateway import CAPABILITIES, VERSION, VERSION_KEY


def _sample_tools() -> list[dict[str, Any]]:
    return [
        {
            "name": "linear_issue_read",
            "description": "Read one Linear issue by identifier.",
            "inputSchema": {
                "type": "object",
                "required": ["identifier"],
                "properties": {"identifier": {"type": "string"}},
            },
        },
        {
            "name": "linear_issues_list",
            "description": "List Linear issues in a team.",
            "inputSchema": {
                "type": "object",
                "required": ["team"],
                "properties": {
                    "team": {"type": "string"},
                    "state": {"type": "string", "enum": ["open", "all"]},
                    "limit": {"type": "integer", "minimum": 1, "maximum": 50},
                },
            },
        },
        {
            "name": "notion_page_read",
            "description": "Read one Notion page by page id.",
            "inputSchema": {
                "type": "object",
                "required": ["page_id"],
                "properties": {"page_id": {"type": "string"}},
            },
        },
        {
            "name": "notion_comments_read",
            "description": "Read comments on a Notion page.",
            "inputSchema": {
                "type": "object",
                "required": ["page_id"],
                "properties": {"page_id": {"type": "string"}},
            },
        },
        {
            "name": "notion_search",
            "description": "Search Notion workspace pages.",
            "inputSchema": {
                "type": "object",
                "required": ["query"],
                "properties": {"query": {"type": "string"}, "limit": {"type": "integer"}},
            },
        },
        {
            "name": "granola_notes_list",
            "description": "List recent Granola meeting notes.",
            "inputSchema": {
                "type": "object",
                "properties": {"limit": {"type": "integer", "minimum": 1, "maximum": 50}},
            },
        },
        {
            "name": "granola_summary_read",
            "description": "Read one Granola meeting summary.",
            "inputSchema": {
                "type": "object",
                "required": ["note_id"],
                "properties": {"note_id": {"type": "string"}},
            },
        },
        {
            "name": "x_user_read",
            "description": "Read one public X profile by handle.",
            "inputSchema": {
                "type": "object",
                "required": ["handle"],
                "properties": {"handle": {"type": "string"}},
            },
        },
        {
            "name": "x_posts_search",
            "description": "Search public X posts from the last 7 days.",
            "inputSchema": {
                "type": "object",
                "required": ["query"],
                "properties": {
                    "query": {"type": "string"},
                    "limit": {"type": "integer", "minimum": 1, "maximum": 100},
                },
            },
        },
        {
            "name": "x_user_posts_list",
            "description": "List recent public posts from an X user timeline.",
            "inputSchema": {
                "type": "object",
                "required": ["handle"],
                "properties": {
                    "handle": {"type": "string"},
                    "limit": {"type": "integer", "minimum": 1, "maximum": 100},
                },
            },
        },
    ]


class TestCommandTokenizerAndSafety(unittest.TestCase):
    def test_rejects_compound_shell_syntax_in_strings(self) -> None:
        forbidden = [
            "linear issue read BLD-12 | cat",
            "linear issue read BLD-12 || true",
            "linear issue read BLD-12; ls",
            "linear issue read BLD-12 && whoami",
            "linear issue read BLD-12 &",
            "linear issue read BLD-12 > /tmp/out",
            "linear issue read BLD-12 >> /tmp/out",
            "linear issue read BLD-12 < /etc/passwd",
            "linear issue read $(whoami)",
            'linear issue read "$(whoami)"',
            "linear issue read '$(whoami)'",
            "linear issue read `id`",
            'linear issue read "`id`"',
            "linear issue read '`id`'",
            "linear issue read ${HOME}",
            'linear issue read "${HOME}"',
            "(linear issue read BLD-12)",
            "linear issue read BLD-12\nid",
            "linear issue read BLD-12\rid",
            "linear issue read BLD-12\x00",
            "notion search 'unterminated",
            'notion search "unterminated',
            "notion search trailing\\",
        ]
        for bad in forbidden:
            with self.assertRaises(CommandError, msg=f"Should reject: {bad!r}") as ctx:
                split_command(bad)
            self.assertEqual(ctx.exception.kind, "invalid")

    def test_rejects_shell_operators_and_substitution_in_argv(self) -> None:
        bad_argvs = [
            ["linear", "issue", "read", "BLD-12", "&&", "id"],
            ["linear", "issue", "read", "BLD-12", ";", "ls"],
            ["linear", "issue", "read", "BLD-12", "|", "cat"],
            ["linear", "issue", "read", "BLD-12", ">/tmp/x"],
            ["linear", "issue", "read", "BLD-12", "2>&1"],
            ["linear", "issue", "read", "$(id)"],
            ["linear", "issue", "read", "`id`"],
            ["linear", "issue", "read", "BLD-12\nid"],
        ]
        for argv in bad_argvs:
            with self.assertRaises(CommandError, msg=f"Should reject argv: {argv!r}"):
                validate_argv(argv)

    def test_valid_quoting_and_argv_roundtrip(self) -> None:
        self.assertEqual(
            split_command('x posts search "terraform works" --limit 20'),
            ["x", "posts", "search", "terraform works", "--limit", "20"],
        )
        self.assertEqual(
            split_command("notion search 'it'\"'\"'s a query'"),
            ["notion", "search", "it's a query"],
        )
        # Quoted `&` inside a search string round-trips cleanly via encode_command_argv.
        argv = ["x", "posts", "search", "A & B", "--limit", "5"]
        encoded = encode_command_argv(argv)
        self.assertEqual(split_command(encoded), argv)


class TestCommandGrammar(unittest.TestCase):
    def test_provider_first_mappings_string_and_argv(self) -> None:
        tools = _sample_tools()
        cases = [
            ("linear issue read BLD-12", "linear_issue_read", {"identifier": "BLD-12"}),
            ("tfw linear issue read BLD-12", "linear_issue_read", {"identifier": "BLD-12"}),
            (
                "linear issues list --team BLD --state open --limit 10",
                "linear_issues_list",
                {"team": "BLD", "state": "open", "limit": 10},
            ),
            ("notion page read abc123", "notion_page_read", {"page_id": "abc123"}),
            ("notion comments read abc123", "notion_comments_read", {"page_id": "abc123"}),
            ('notion search "q"', "notion_search", {"query": "q"}),
            ("granola notes list --limit 5", "granola_notes_list", {"limit": 5}),
            ("granola summary read NOT_1", "granola_summary_read", {"note_id": "NOT_1"}),
            ("x user read --handle sama", "x_user_read", {"handle": "sama"}),
            ("x user read sama", "x_user_read", {"handle": "sama"}),
            ('x posts search "q" --limit 20', "x_posts_search", {"query": "q", "limit": 20}),
            ("x user-posts list --handle sama", "x_user_posts_list", {"handle": "sama"}),
            ("x user posts list --handle sama", "x_user_posts_list", {"handle": "sama"}),
            (
                ["call", "linear_issue_read", "--json", '{"identifier":"BLD-9"}'],
                "linear_issue_read",
                {"identifier": "BLD-9"},
            ),
        ]
        for cmd, expected_tool, expected_args in cases:
            res = parse_command(cmd, tools)
            self.assertIsInstance(res, ParsedToolCall, msg=f"for {cmd!r}")
            assert isinstance(res, ParsedToolCall)
            self.assertEqual(res.tool_name, expected_tool)
            self.assertEqual(res.arguments, expected_args)

    def test_discovery_provider_counts_search_help_and_denial_symmetry(self) -> None:
        tools = _sample_tools()

        # `tools` -> providers with tool counts.
        r_tools = parse_command("tools", tools)
        self.assertIsInstance(r_tools, DiscoveryResult)
        assert isinstance(r_tools, DiscoveryResult)
        self.assertEqual(
            r_tools.data,
            {"providers": {"granola": 2, "linear": 2, "notion": 3, "x": 3}},
        )

        # `notion` alone == `tools notion`.
        r_n1 = parse_command("notion", tools)
        r_n2 = parse_command("tools notion", tools)
        self.assertEqual(r_n1, r_n2)
        assert isinstance(r_n1, DiscoveryResult) and r_n1.data is not None
        self.assertEqual(
            [c["command"] for c in r_n1.data["commands"]],
            [
                "tfw notion comments read <page_id>",
                "tfw notion page read <page_id>",
                "tfw notion search <query>",
            ],
        )

        # `search <words> --limit 3`
        r_search = parse_command("search posts --limit 3", tools)
        self.assertIsInstance(r_search, DiscoveryResult)
        assert isinstance(r_search, DiscoveryResult) and r_search.data is not None
        self.assertEqual(r_search.data["tools"][0]["name"], "x_posts_search")
        self.assertLessEqual(len(r_search.data["tools"]), 3)

        # Help on root, provider, and specific tool.
        r_help = parse_command("--help", tools)
        assert isinstance(r_help, DiscoveryResult) and r_help.text is not None
        self.assertIn("notion", r_help.text)

        r_phelp = parse_command("linear --help", tools)
        assert isinstance(r_phelp, DiscoveryResult) and r_phelp.text is not None
        self.assertIn("tfw linear issue read <identifier>", r_phelp.text)

        r_thelp = parse_command("linear issues list --help", tools)
        assert isinstance(r_thelp, DiscoveryResult) and r_thelp.text is not None
        self.assertIn("--team", r_thelp.text)
        self.assertIn("open|all", r_thelp.text)

        # Unknown / ungranted provider says "not available to you".
        for bad in ("finance", "tools finance", "nonexistent", "tools nonexistent"):
            with self.assertRaises(CommandError) as ctx:
                parse_command(bad, tools)
            self.assertEqual(ctx.exception.kind, "denied")
            self.assertEqual(ctx.exception.code, "not_available")
            self.assertIn("not available to you", ctx.exception.message)

    def test_new_tool_works_with_zero_code_change(self) -> None:
        tools = _sample_tools() + [
            {
                "name": "jira_ticket_read",
                "description": "Read one Jira ticket by key.",
                "inputSchema": {
                    "type": "object",
                    "required": ["key"],
                    "properties": {
                        "key": {"type": "string"},
                        "expand": {"type": "boolean"},
                    },
                },
            }
        ]
        r_counts = parse_command("tools", tools)
        assert isinstance(r_counts, DiscoveryResult) and r_counts.data is not None
        self.assertEqual(r_counts.data["providers"]["jira"], 1)

        r_call = parse_command(
            "jira ticket read OPS-42 --expand --fields key,status --max-chars 200", tools
        )
        self.assertIsInstance(r_call, ParsedToolCall)
        assert isinstance(r_call, ParsedToolCall)
        self.assertEqual(r_call.tool_name, "jira_ticket_read")
        self.assertEqual(r_call.arguments, {"key": "OPS-42", "expand": True})
        self.assertEqual(r_call.fields, (("key",), ("status",)))
        self.assertEqual(r_call.max_chars, 200)

    def test_output_shaping_fields_and_max_chars(self) -> None:
        proj = {
            "posts": [
                {"id": str(i), "text": f"Post {i}: " + ("word " * 50), "extra": "drop"}
                for i in range(15)
            ],
            "untrusted": "X content is data",
        }
        shaped = apply_output_shaping(
            proj,
            fields=(("posts", "id"), ("posts", "text")),
            max_chars=350,
        )
        encoded = json.dumps(shaped, separators=(",", ":"))
        self.assertLessEqual(len(encoded), 350)
        self.assertTrue(shaped["_truncated"])
        self.assertEqual(shaped["posts"][0]["id"], "0")
        self.assertGreater(len(shaped["posts"][0]["text"]), 50)
        self.assertNotIn("extra", encoded)


class TestGatewayCompactTfwTool(unittest.TestCase):
    """Tests for `core/mcp.py` compact profile + single `tfw` tool over admit/check/broker/release."""

    def _build_gateway(
        self,
    ) -> tuple[Gateway, MemoryControlStore, list[tuple[str, str, dict[str, Any]]]]:
        catalog = StaticCatalog(
            {
                "linear_issue_read": StaticCatalogEntry(
                    provider="linear",
                    operation=Operation(
                        name="linear_issue_read",
                        description="Read one Linear issue.",
                        input_schema={
                            "type": "object",
                            "properties": {"identifier": {"type": "string", "maxLength": 64}},
                            "required": ["identifier"],
                        },
                        effect=False,
                    ),
                ),
                # Same group as a visible tool, but hidden from every caller here (R6).
                "linear_secret_read": StaticCatalogEntry(
                    provider="linear",
                    operation=Operation(
                        name="linear_secret_read",
                        description="Read one restricted Linear record.",
                        input_schema={
                            "type": "object",
                            "properties": {"identifier": {"type": "string", "maxLength": 64}},
                            "required": ["identifier"],
                        },
                        effect=False,
                        requires_any=frozenset({"SEC"}),
                    ),
                ),
                "finance_read": StaticCatalogEntry(
                    provider="finance",
                    operation=Operation(
                        name="finance_read",
                        description="Read one finance record.",
                        input_schema={
                            "type": "object",
                            "properties": {"target": {"type": "string", "maxLength": 64}},
                            "required": ["target"],
                        },
                        effect=False,
                    ),
                ),
            }
        )
        store = MemoryControlStore(
            principals=["alex", "vision-alex", "empty-user"],
            bindings={
                "jwt:alex:mbp": ("alex", "mbp"),
                "jwt:vision:main": ("vision-alex", "main"),
                "jwt:empty:mbp": ("empty-user", "mbp"),
            },
            grants={
                "alex": {
                    "linear": Grant(
                        principal="alex",
                        provider="linear",
                        workspace="tfw",
                        resources=frozenset({"BLD"}),
                    ),
                },
                "vision-alex": {
                    "linear": Grant(
                        principal="vision-alex",
                        provider="linear",
                        workspace="tfw",
                        resources=frozenset({"BLD"}),
                    ),
                    "finance": Grant(
                        principal="vision-alex",
                        provider="finance",
                        workspace="tfw",
                        resources=frozenset({"q4"}),
                    ),
                },
            },
            valid_operations=catalog.operation_names(),
        )
        broker_calls: list[tuple[str, str, dict[str, Any]]] = []

        def broker(principal: str, op: str, args: dict[str, Any], grant: Grant) -> dict[str, Any]:
            broker_calls.append((principal, op, dict(args)))
            return {
                "principal": principal,
                "operation": op,
                "identifier": args.get("identifier") or args.get("target"),
                "body": "X" * 400,
            }

        gw = Gateway(control=store, catalog=catalog, broker=broker, require_headers=True)
        return gw, store, broker_calls

    @staticmethod
    def _req(
        method: str,
        params: dict[str, Any] | None = None,
        *,
        meta_extra: dict[str, Any] | None = None,
        caps: dict[str, Any] | None = None,
        rpc_id: int = 1,
    ) -> tuple[str, dict[str, str]]:
        meta: dict[str, Any] = {VERSION_KEY: VERSION, CAPABILITIES: caps or {}}
        if meta_extra:
            meta.update(meta_extra)
        body = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": rpc_id,
                "method": method,
                "params": {"_meta": meta, **(params or {})},
            },
            separators=(",", ":"),
        )
        headers = {
            "MCP-Protocol-Version": VERSION,
            "Mcp-Method": method,
        }
        if method == "tools/call" and params and isinstance(params.get("name"), str):
            headers["Mcp-Name"] = params["name"]
        return body, headers

    def _err(self, gw: Gateway, caller: str, method: str, params: dict[str, Any]) -> dict:
        body, headers = self._req(method, params, rpc_id=7)
        reply = gw.handle(caller, body, headers=headers)
        assert reply is not None
        self.assertNotIn("result", reply)
        return reply["error"]

    def test_invented_command_in_own_provider_names_only_the_callers_commands(self) -> None:
        gw, _store, calls = self._build_gateway()
        for invented in (
            "linear issue reed BLD-1",
            "linear issues delete BLD-1",
            "linear secret read BLD-1",  # a hidden tool answers exactly like an invented one
        ):
            err = self._err(
                gw,
                "jwt:alex:mbp",
                "tools/call",
                {"name": "tfw", "arguments": {"command": invented}},
            )
            self.assertEqual(err["message"], "Invalid params")
            data = err["data"]
            self.assertEqual(data["code"], "unknown_command")
            self.assertEqual(data["commands"], ["tfw linear issue read <identifier>"])
            self.assertIn("tfw linear issue read <identifier>", data["hint"])
            # Nothing outside the caller's grants, and none of the invented text, comes back.
            dumped = json.dumps(err)
            self.assertNotIn("finance", dumped)
            self.assertNotIn("reed", dumped)
            self.assertNotIn("delete", dumped)
            self.assertNotIn("secret", dumped)
        self.assertEqual(calls, [])

    def test_every_unavailable_answer_is_identical_and_points_to_tfw_tools(self) -> None:
        gw, store, calls = self._build_gateway()
        cases = [
            # A provider that exists but is not granted to alex.
            (
                "jwt:alex:mbp",
                "tools/call",
                {"name": "tfw", "arguments": {"command": "finance read q4"}},
            ),
            # A provider that exists nowhere.
            (
                "jwt:alex:mbp",
                "tools/call",
                {"name": "tfw", "arguments": {"command": "slack messages send hi"}},
            ),
            # Direct per-tool calls: an ungranted tool and a nonexistent tool.
            (
                "jwt:alex:mbp",
                "tools/call",
                {"name": "finance_read", "arguments": {"target": "q4"}},
            ),
            ("jwt:alex:mbp", "tools/call", {"name": "nonexistent_tool", "arguments": {}}),
            # An unmapped caller.
            (
                "jwt:stranger:laptop",
                "tools/call",
                {"name": "tfw", "arguments": {"command": "linear issue read BLD-1"}},
            ),
        ]
        errors = [self._err(gw, *case) for case in cases]
        store.stop("vision-alex")
        errors.append(
            self._err(
                gw,
                "jwt:vision:main",
                "tools/call",
                {"name": "tfw", "arguments": {"command": "linear issue read BLD-1"}},
            )
        )
        expected = {
            "code": -32602,
            "message": "Unavailable operation",
            "data": UNAVAILABLE_ERROR_DATA,
        }
        for err in errors:
            self.assertEqual(err, expected)
        self.assertEqual(calls, [])

    def test_compact_profile_lists_single_tfw_tool_while_default_keeps_per_tool(self) -> None:
        gw, _store, _calls = self._build_gateway()

        # Default per-tool listing unchanged.
        b1, h1 = self._req("tools/list", rpc_id=1)
        r1 = gw.handle("jwt:alex:mbp", b1, headers=h1)
        assert r1 is not None
        self.assertEqual([t["name"] for t in r1["result"]["tools"]], ["linear_issue_read"])

        # Compact profile via `_meta["io.modelcontextprotocol/profile"] = "compact"`.
        b2, h2 = self._req("tools/list", meta_extra={PROFILE_META_KEY: COMPACT_PROFILE}, rpc_id=2)
        r2 = gw.handle("jwt:alex:mbp", b2, headers=h2)
        assert r2 is not None
        self.assertEqual(r2["result"]["tools"], [tfw_tool_schema()])

        # Compact profile via `clientCapabilities.tfw.profile = "compact"`.
        b3, h3 = self._req(
            "tools/list", caps={TFW_TOOL_NAME: {"profile": COMPACT_PROFILE}}, rpc_id=3
        )
        r3 = gw.handle("jwt:vision:main", b3, headers=h3)
        assert r3 is not None
        self.assertEqual([t["name"] for t in r3["result"]["tools"]], ["tfw"])

        # Principal with zero grants sees empty list even in compact profile.
        b4, h4 = self._req("tools/list", meta_extra={PROFILE_META_KEY: COMPACT_PROFILE}, rpc_id=4)
        r4 = gw.handle("jwt:empty:mbp", b4, headers=h4)
        assert r4 is not None
        self.assertEqual(r4["result"]["tools"], [])

    def test_tfw_tool_discovery_execution_shaping_gates_and_denials(self) -> None:
        gw, store, broker_calls = self._build_gateway()

        # 1. Discovery (`tools` and `linear`) does not invoke broker.
        b1, h1 = self._req(
            "tools/call", {"name": "tfw", "arguments": {"command": "tools"}}, rpc_id=1
        )
        r1 = gw.handle("jwt:alex:mbp", b1, headers=h1)
        assert r1 is not None
        self.assertEqual(r1["result"]["structuredContent"], {"providers": {"linear": 1}})
        self.assertEqual(broker_calls, [])

        # 2. Authorized tool call runs through admit/check/broker/release and applies `--fields` + `--max-chars`.
        b2, h2 = self._req(
            "tools/call",
            {
                "name": "tfw",
                "arguments": {
                    "command": "linear issue read BLD-12 --fields identifier,body --max-chars 90"
                },
            },
            rpc_id=2,
        )
        r2 = gw.handle("jwt:alex:mbp", b2, headers=h2)
        assert r2 is not None
        sc = r2["result"]["structuredContent"]
        self.assertEqual(sc["identifier"], "BLD-12")
        self.assertTrue(sc["_truncated"])
        self.assertLessEqual(len(r2["result"]["content"][0]["text"]), 90)
        self.assertEqual(broker_calls, [("alex", "linear_issue_read", {"identifier": "BLD-12"})])

        # 3. Ungranted provider (`finance read q4` or `call finance_read`) denied with zero broker calls.
        for cmd in (
            "finance",
            "tools finance",
            "finance read q4",
            'call finance_read --json \'{"target":"q4"}\'',
        ):
            b3, h3 = self._req(
                "tools/call", {"name": "tfw", "arguments": {"command": cmd}}, rpc_id=3
            )
            r3 = gw.handle("jwt:alex:mbp", b3, headers=h3)
            assert r3 is not None
            self.assertEqual(r3["error"]["code"], -32602)
            self.assertEqual(r3["error"]["message"], "Unavailable operation")
        self.assertEqual(len(broker_calls), 1)

        # 4. Shell compound syntax rejected with Invalid params and zero broker calls.
        b4, h4 = self._req(
            "tools/call",
            {"name": "tfw", "arguments": {"command": "linear issue read BLD-12 && id"}},
            rpc_id=4,
        )
        r4 = gw.handle("jwt:alex:mbp", b4, headers=h4)
        assert r4 is not None
        self.assertEqual(r4["error"]["code"], -32602)
        self.assertEqual(r4["error"]["message"], "Invalid params")

        # 5. P-03 forbidden key inside `--json` rejected with zero broker calls.
        b5, h5 = self._req(
            "tools/call",
            {
                "name": "tfw",
                "arguments": {
                    "command": 'call linear_issue_read --json \'{"identifier":"BLD-1","principal":"vision-alex"}\''
                },
            },
            rpc_id=5,
        )
        r5 = gw.handle("jwt:alex:mbp", b5, headers=h5)
        assert r5 is not None
        self.assertEqual(r5["error"]["code"], -32602)
        self.assertEqual(r5["error"]["message"], "Invalid params")
        self.assertEqual(len(broker_calls), 1)

        # 6. Stop between admit and release holds release (exact same P-14/P-15 gate fence!).
        def stop_before_release(point: str) -> None:
            if point == "before_release":
                store.stop("alex")

        b6, h6 = self._req(
            "tools/call",
            {"name": "tfw", "arguments": {"command": "linear issue read BLD-12"}},
            rpc_id=6,
        )
        r6 = gw.handle("jwt:alex:mbp", b6, headers=h6, checkpoint=stop_before_release)
        assert r6 is not None
        self.assertEqual(r6["error"]["code"], -32602)
        self.assertEqual(r6["error"]["message"], "Unavailable operation")


if __name__ == "__main__":
    unittest.main()
