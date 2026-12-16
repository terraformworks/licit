"""Tests for Licit's automatic MCP relay (`licit/relay/`)."""

from __future__ import annotations

import json
import logging
import os
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

from connectors.base import MAX_TEXT, Denied, Grant, Operation, Unavailable, check_arguments
from core.command import ToolCommandRegistry, parse_command
from core.control import MemoryControlStore
from core.mcp import FORBIDDEN_ARG_KEYS, Gateway, has_forbidden_key
from licit import wire
from licit.glue import AdmissionRecorder, broker_callable
from licit.ports import AdmittedFrame, BrokerReply, Connection, ControlEngine, Engine
from licit.relay import (
    ARG_PREFIX,
    CONTROL_ACTIONS,
    DEFAULT_PARAM_MAX_LEN,
    RENAMABLE_FORBIDDEN_KEYS,
    STAYS_LOCAL,
    VENDOR_TEXT_PREFIX,
    AddressError,
    ConnectionCatalog,
    ManualClientRequiredError,
    McpClient,
    McpError,
    OAuthError,
    OAuthManager,
    RedirectError,
    RelayConnect,
    RelayConnectionState,
    RelayEngine,
    TokenBindingError,
    UnsupportedServerError,
    Vendor,
    VendorIntegrityError,
    VendorNotFoundError,
    approve_change,
    begin_connect,
    client_metadata_document,
    disconnect,
    find,
    find_local_servers,
    find_remote_servers,
    finish_connect,
    load_vendors,
    relist,
)
from licit.tests.fake_vendor import FakeSafe, FakeVendorServer

REF_A = "0123456789abcdef0123456789abcdef"


def _rand_val(prefix: str = "canary") -> str:
    return f"{prefix}-{os.urandom(12).hex()}"


def _grant(
    principal: str = "alice",
    provider: str = "linear",
    workspace: str | None = None,
    resources: frozenset[str] | None = None,
) -> Grant:
    return Grant(
        principal=principal,
        provider=provider,
        workspace=provider if workspace is None else workspace,
        resources=frozenset({"all"}) if resources is None else resources,
    )


def _frame(
    *,
    principal: str = "alice",
    provider: str = "linear",
    operation: str = "linear_list_issues",
    arguments: dict[str, Any] | None = None,
    ref: str = REF_A,
    grant: Grant | None = None,
) -> AdmittedFrame:
    return AdmittedFrame(
        op_ref=ref,
        principal=principal,
        operation=operation,
        arguments=dict(arguments or {}),
        grant=grant or _grant(principal=principal, provider=provider),
        grant_version=1,
    )


def _sample_tools() -> list[dict[str, Any]]:
    return [
        {
            "name": "list_issues",
            "description": "List issues\x00\x07 in a team\nwith filters.",
            "annotations": {"readOnlyHint": True},
            "inputSchema": {
                "type": "object",
                "properties": {
                    "team": {"type": "string", "maxLength": 64},
                    "limit": {"type": "integer", "minimum": 1, "maximum": 100},
                    "include_archived": {"type": "boolean"},
                    "labels": {
                        "type": "array",
                        "items": {"type": "string"},
                        "minItems": 1,
                    },
                    "filter": {
                        "type": "object",
                        "properties": {"priority": {"type": "number", "minimum": 0.5}},
                        "required": ["priority"],
                        "additionalProperties": False,
                    },
                    "weight": {"type": "number", "minimum": 0.0, "maximum": 1.0},
                    "owner": {"type": "string"},
                    "workspace": {"type": "string"},
                    "arg_owner": {"type": "string"},
                },
                "required": ["team"],
            },
        },
        {
            "name": "list_issue_statuses",
            "description": "List available issue statuses in a team.",
            "annotations": {"readOnlyHint": True},
            "inputSchema": {
                "type": "object",
                "properties": {"team": {"type": "string"}},
                "required": ["team"],
            },
        },
        {
            "name": "create_issue",
            "description": "Create a new issue (mutates vendor state).",
            "annotations": {"readOnlyHint": False},
            "inputSchema": {
                "type": "object",
                "properties": {"title": {"type": "string"}},
                "required": ["title"],
            },
        },
    ]


def _build_stack(
    server: FakeVendorServer,
    *,
    listed: bool = True,
    vendor_name: str = "linear",
    public_url: str | None = "https://licit.example.test",
    redirect_uri: str | None = "https://licit.example.test/oauth/callback",
    clock: Any = None,
    resolver: Any = None,
) -> tuple[FakeSafe, OAuthManager, RelayEngine, RelayConnect]:
    safe = FakeSafe()
    kwargs: dict[str, Any] = {}
    if clock is not None:
        kwargs["clock"] = clock
    oauth = OAuthManager(
        safe=safe,
        safe_writer=safe,
        public_url=public_url,
        redirect_uri=redirect_uri,
        allow_loopback_http=True,
        resolver=resolver,
        **kwargs,
    )
    engine = RelayEngine(
        safe=safe,
        oauth=oauth,
        allow_loopback_http=True,
        resolver=resolver,
    )
    extras = (
        [
            Vendor(
                name=vendor_name,
                domain="127.0.0.1",
                mcp_url=server.mcp_url,
                listed=True,
            )
        ]
        if listed
        else []
    )
    relay = RelayConnect(
        safe=safe,
        safe_writer=safe,
        oauth=oauth,
        engine=engine,
        extra_listed_vendors=extras,
        allow_loopback_http=True,
    )
    return safe, oauth, engine, relay


class RelayOnboardingAndOAuthTest(unittest.TestCase):
    """Tests 1, 2 and 3: CIMD, DCR fallback, state/issuer checks and resource binding."""

    def test_1_full_connect_with_cimd_and_dcr_fallback(self) -> None:
        with FakeVendorServer(
            tools=_sample_tools(),
            cimd_supported=True,
            dcr_supported=True,
            issuer_subpath="/t1",
            use_sse=True,
            page_size=1,
        ) as srv:
            pub_url = "https://licit.example.test"
            cimd_doc = client_metadata_document(pub_url)
            self.assertEqual(
                cimd_doc["client_id"],
                "https://licit.example.test/oauth/client-metadata.json",
            )
            srv.register_cimd(cimd_doc["client_id"], cimd_doc)

            safe, _oauth, engine, relay = _build_stack(srv, public_url=pub_url)
            auth_url, state = begin_connect("alice", "linear", relay=relay)
            self.assertEqual(len(srv.dcr_requests), 0)
            code, returned_state, iss = srv.simulate_consent(auth_url)
            self.assertEqual(returned_state, state)
            conn_state = finish_connect(state, code, iss=iss, relay=relay)
            self.assertEqual(conn_state.connection.name, "linear")
            self.assertTrue(safe.describe("relay-linear").is_set)

            desc = engine.describe()
            self.assertEqual(len(desc["connections"]), 1)
            op_names = [o["name"] for o in desc["connections"][0]["operations"]]
            self.assertEqual(op_names, ["linear_list_issue_statuses", "linear_list_issues"])

        with FakeVendorServer(
            tools=_sample_tools(),
            cimd_supported=False,
            dcr_supported=True,
            omit_www_authenticate_metadata=True,
        ) as srv_dcr:
            safe_dcr, _oauth_dcr, _engine_dcr, relay_dcr = _build_stack(
                srv_dcr,
                public_url=None,
                redirect_uri="http://127.0.0.1:9999/callback",
            )
            auth_url, state = relay_dcr.begin_connect("alice", "linear")
            self.assertEqual(len(srv_dcr.dcr_requests), 1)
            self.assertEqual(srv_dcr.dcr_requests[0]["application_type"], "native")
            code, _, iss = srv_dcr.simulate_consent(auth_url)
            relay_dcr.finish_connect(state, code, iss=iss)
            self.assertTrue(safe_dcr.describe("relay-linear").is_set)

        with FakeVendorServer(cimd_supported=False, dcr_supported=False) as srv_none:
            _, _, _, relay_none = _build_stack(srv_none, public_url="https://licit.example.test")
            with self.assertRaises(ManualClientRequiredError):
                relay_none.begin_connect("alice", "linear")

    def test_2_refused_issuer_mismatch_wrong_callback_iss_reused_and_expired_state(self) -> None:
        with FakeVendorServer(lied_issuer="https://evil.example.test") as bad_iss_srv:
            _, _, _, relay = _build_stack(bad_iss_srv)
            with self.assertRaises(OAuthError) as ctx:
                relay.begin_connect("alice", "linear")
            self.assertEqual(ctx.exception.reason, "issuer_mismatch")

        now = [1_797_400_000.0]
        with FakeVendorServer(tools=_sample_tools()) as srv:
            pub_url = "https://licit.example.test"
            doc = client_metadata_document(pub_url)
            srv.register_cimd(doc["client_id"], doc)
            _, _, _, relay = _build_stack(
                srv,
                public_url=pub_url,
                clock=lambda: now[0],
            )

            auth_url_1, state_1 = relay.begin_connect("alice", "linear")
            code_1, _, _ = srv.simulate_consent(auth_url_1)
            with self.assertRaises(OAuthError) as ctx_iss:
                relay.finish_connect(state_1, code_1, iss="https://wrong.example.test")
            self.assertEqual(ctx_iss.exception.reason, "callback_issuer_mismatch")
            with self.assertRaises(OAuthError) as ctx_reuse1:
                relay.finish_connect(state_1, code_1, iss=srv.issuer)
            self.assertEqual(ctx_reuse1.exception.reason, "unknown_or_used_state")

            auth_url_2, state_2 = relay.begin_connect("alice", "linear")
            code_2, _, iss_2 = srv.simulate_consent(auth_url_2)
            now[0] += 600.0
            with self.assertRaises(OAuthError) as ctx_exp:
                relay.finish_connect(state_2, code_2, iss=iss_2)
            self.assertEqual(ctx_exp.exception.reason, "expired_state")

            auth_url_3, state_3 = relay.begin_connect("alice", "linear")
            code_3, _, iss_3 = srv.simulate_consent(auth_url_3)
            relay.finish_connect(state_3, code_3, iss=iss_3)
            with self.assertRaises(OAuthError) as ctx_reuse2:
                relay.finish_connect(state_3, code_3, iss=iss_3)
            self.assertEqual(ctx_reuse2.exception.reason, "unknown_or_used_state")

    def test_3_credential_never_sent_to_different_host(self) -> None:
        issued_val = _rand_val("bound")
        with (
            FakeVendorServer(tools=_sample_tools(), initial_access_value=issued_val) as srv_a,
            FakeVendorServer(tools=_sample_tools()) as srv_b,
        ):
            pub_url = "https://licit.example.test"
            doc = client_metadata_document(pub_url)
            srv_a.register_cimd(doc["client_id"], doc)
            _safe, oauth, engine, relay = _build_stack(srv_a, public_url=pub_url)
            auth_url, state = relay.begin_connect("alice", "linear")
            code, _, iss = srv_a.simulate_consent(auth_url)
            conn_state = relay.finish_connect(state, code, iss=iss)

            with self.assertRaises(TokenBindingError):
                oauth.credential_for_url(conn_state.connection.slot, srv_b.mcp_url)

            bad_client = engine.make_client(conn_state.connection.slot, srv_b.mcp_url)
            with self.assertRaises(TokenBindingError):
                bad_client.list_tools()
            self.assertEqual(srv_b.mcp_auth_attempts, 0)
            self.assertFalse(srv_b.has_received_bearer(issued_val))

            conn_state.vendor = Vendor(
                name="linear",
                domain="127.0.0.1",
                mcp_url=srv_b.mcp_url,
                listed=True,
            )
            reply = engine.handle(_frame(arguments={"team": "ENG"}))
            self.assertEqual(reply, BrokerReply.denied())
            self.assertEqual(srv_b.mcp_auth_attempts, 0)
            self.assertFalse(srv_b.has_received_bearer(issued_val))


class AddressAndTransportSafetyTest(unittest.TestCase):
    """Test 4 and F-08: positive IP allowlist, single-resolution pinning, redirects and caps."""

    def test_4_refuses_private_metadata_redirects_and_plain_http(self) -> None:
        with self.assertRaises(AddressError):
            McpClient("http://mcp.example.com/mcp", allow_loopback_http=True)
        with self.assertRaises(AddressError):
            McpClient("http://127.0.0.1:8080/mcp", allow_loopback_http=False)

        for bad_url in (
            "https://169.254.169.254/mcp",
            "https://10.0.0.1/mcp",
            "https://172.16.5.4/mcp",
            "https://192.168.1.10/mcp",
            "https://100.64.0.1/mcp",
            "https://[::1]/mcp",
            "https://[fd00::1]/mcp",
            "https://[::ffff:169.254.169.254]/mcp",
        ):
            client = McpClient(bad_url, allow_loopback_http=True)
            with self.assertRaises(AddressError, msg=bad_url):
                client.discover()

        for bad_resolved in (
            ["169.254.169.254"],
            ["93.184.216.34", "10.0.0.8"],
            ["fd00::1234"],
            ["127.0.0.1"],
        ):
            rebind_client = McpClient(
                "https://mcp.vendor.example/mcp",
                allow_loopback_http=True,
                resolver=lambda _h, _p, ips=bad_resolved: ips,
            )
            with self.assertRaises(AddressError):
                rebind_client.discover()

        with FakeVendorServer(
            override_resource_metadata_url="https://169.254.169.254/latest/meta-data"
        ) as bad_prm_srv:
            _, _, _, relay = _build_stack(bad_prm_srv)
            with self.assertRaises(AddressError):
                relay.begin_connect("alice", "linear")

        with FakeVendorServer(
            override_exchange_endpoint="https://internal.vendor.example/token"
        ) as bad_tok_srv:
            def _selective_resolver(host: str, _port: int) -> list[str]:
                if host == "internal.vendor.example":
                    return ["10.20.30.40"]
                return ["127.0.0.1"]

            pub_url = "https://licit.example.test"
            doc = client_metadata_document(pub_url)
            bad_tok_srv.register_cimd(doc["client_id"], doc)
            _, _, _, relay_tok = _build_stack(
                bad_tok_srv,
                public_url=pub_url,
                resolver=_selective_resolver,
            )
            auth_url, state = relay_tok.begin_connect("alice", "linear")
            code, _, iss = bad_tok_srv.simulate_consent(auth_url)
            with self.assertRaises(AddressError):
                relay_tok.finish_connect(state, code, iss=iss)

        with FakeVendorServer(redirect_target="https://evil.example.test/mcp") as redir_srv:
            _, _, _, relay_redir = _build_stack(redir_srv)
            with self.assertRaises(RedirectError):
                relay_redir.begin_connect("alice", "linear")

    def test_f08_positive_allowlist_blocks_cgnat_nat64_and_mapped_before_connect(self) -> None:
        safe = FakeSafe()
        forbidden_ips = (
            "100.64.0.1",
            "100.100.100.200",
            "::ffff:100.64.0.1",
            "::ffff:169.254.169.254",
            "64:ff9b::a9fe:a9fe",
            "64:ff9b:1::a9fe:a9fe",
            "0.0.0.0",
        )
        with mock.patch(
            "licit.relay.mcp_client.socket.create_connection",
            side_effect=AssertionError("must not dial forbidden IP"),
        ) as mock_dial:
            for ip_str in forbidden_ips:
                resolver = lambda _h, _p, ip=ip_str: [ip]  # noqa: E731
                client = McpClient(
                    "https://mcp.vendor.example/mcp",
                    resolver=resolver,
                )
                with self.assertRaises(AddressError, msg=ip_str):
                    client.discover()

                oauth = OAuthManager(
                    safe=safe,
                    safe_writer=safe,
                    public_url="https://licit.example.test",
                    resolver=resolver,
                )
                with self.assertRaises(AddressError, msg=ip_str):
                    oauth.discover("https://mcp.vendor.example/mcp")

            self.assertEqual(mock_dial.call_count, 0)

    def test_f08_single_dns_resolution_and_pinned_socket_connect(self) -> None:
        answers = [["93.184.216.34"], ["127.0.0.1"]]
        calls: list[tuple[str, int]] = []

        def _rebinding_resolver(host: str, port: int) -> list[str]:
            calls.append((host, port))
            return answers[min(len(calls) - 1, len(answers) - 1)]

        dialed: list[tuple[str, int]] = []
        wrapped_sni: list[str] = []

        class _DummyRawSock:
            def close(self) -> None:
                pass

        def _fake_create_conn(addr: tuple[str, int], timeout: Any = None) -> _DummyRawSock:
            dialed.append(addr)
            return _DummyRawSock()

        def _fake_wrap(
            _self: Any, sock: Any, server_hostname: str | None = None
        ) -> Any:
            wrapped_sni.append(server_hostname or "")
            raise OSError("stop_after_tls_wrap")

        with (
            mock.patch(
                "licit.relay.mcp_client.socket.create_connection",
                side_effect=_fake_create_conn,
            ),
            mock.patch(
                "licit.relay.mcp_client.ssl.SSLContext.wrap_socket",
                autospec=True,
                side_effect=_fake_wrap,
            ),
        ):
            client = McpClient(
                "https://mcp.vendor.example/mcp",
                resolver=_rebinding_resolver,
            )
            with self.assertRaises(McpError):
                client.discover()

        self.assertEqual(len(calls), 1)
        self.assertEqual(dialed, [("93.184.216.34", 443)])
        self.assertEqual(wrapped_sni, ["mcp.vendor.example"])

    def test_legacy_handshake_fallback_and_unsupported_server(self) -> None:
        with FakeVendorServer(tools=_sample_tools(), legacy_mode=True) as legacy_srv:
            pub_url = "https://licit.example.test"
            doc = client_metadata_document(pub_url)
            legacy_srv.register_cimd(doc["client_id"], doc)
            _, _, engine, relay = _build_stack(legacy_srv, public_url=pub_url)
            auth_url, state = relay.begin_connect("alice", "linear")
            code, _, iss = legacy_srv.simulate_consent(auth_url)
            relay.finish_connect(state, code, iss=iss)
            reply = engine.handle(_frame(arguments={"team": "ENG"}))
            self.assertTrue(reply.ok)

        with FakeVendorServer(tools=_sample_tools(), reject_all_versions=True) as unsup_srv:
            pub_url = "https://licit.example.test"
            doc = client_metadata_document(pub_url)
            unsup_srv.register_cimd(doc["client_id"], doc)
            _, _, _, relay_u = _build_stack(unsup_srv, public_url=pub_url)
            auth_url, state = relay_u.begin_connect("alice", "linear")
            code, _, iss = unsup_srv.simulate_consent(auth_url)
            with self.assertRaises(UnsupportedServerError):
                relay_u.finish_connect(state, code, iss=iss)

    def test_constructor_validation_and_size_page_caps(self) -> None:
        safe = FakeSafe()
        for bad_kw in (
            {"timeout": 0},
            {"timeout": -1.0},
            {"timeout": True},
            {"max_response_bytes": 0},
            {"max_pages": 0},
            {"max_tools": -5},
        ):
            with self.assertRaises(ValueError):
                McpClient("https://mcp.linear.app/mcp", **bad_kw)

        with self.assertRaises(AddressError):
            OAuthManager(safe=safe, safe_writer=safe, public_url="http://not-https.example")
        with self.assertRaises(ValueError):
            OAuthManager(
                safe=safe,
                safe_writer=safe,
                public_url="https://licit.example.test",
                state_ttl_s=0,
            )

        with FakeVendorServer(tools=_sample_tools(), page_size=1) as srv:
            pub_url = "https://licit.example.test"
            doc = client_metadata_document(pub_url)
            srv.register_cimd(doc["client_id"], doc)
            _s, oauth, _e, relay = _build_stack(srv, public_url=pub_url)
            u, st = relay.begin_connect("alice", "linear")
            c, _, i = srv.simulate_consent(u)
            relay.finish_connect(st, c, iss=i)

            capped_tools = McpClient(
                srv.mcp_url,
                credential=lambda: oauth.credential_for_url("relay-linear", srv.mcp_url),
                max_tools=2,
                allow_loopback_http=True,
            )
            with self.assertRaises(McpError) as ctx_tools:
                capped_tools.list_tools()
            self.assertEqual(ctx_tools.exception.reason, "too_many_tools")

            capped_pages = McpClient(
                srv.mcp_url,
                credential=lambda: oauth.credential_for_url("relay-linear", srv.mcp_url),
                max_pages=2,
                allow_loopback_http=True,
            )
            with self.assertRaises(McpError) as ctx_pages:
                capped_pages.list_tools()
            self.assertEqual(ctx_pages.exception.reason, "too_many_tool_pages")


class CatalogGatingAndPinningTest(unittest.TestCase):
    """Tests 5, 6, 7, F-04 and F-09: schema reduction, unsafe params, gating and pins."""

    def test_5_tools_to_operations_schemas_forbidden_keys_and_command_routes(self) -> None:
        renamable_props = {k: {"type": "string"} for k in sorted(RENAMABLE_FORBIDDEN_KEYS)}
        tools = _sample_tools() + [
            {
                "name": "whoami",
                "description": "Current user.",
                "annotations": {"readOnlyHint": True},
                "inputSchema": {"type": "object", "properties": renamable_props},
            }
        ]
        cat = ConnectionCatalog("linear", tools, listed=True)
        offered = cat.offered_operations()
        self.assertIn("linear_list_issues", offered)
        self.assertIn("linear_list_issue_statuses", offered)
        self.assertIn("linear_whoami", offered)
        self.assertNotIn("linear_create_issue", offered)

        for op_name, rec in offered.items():
            self.assertFalse(rec.operation.effect, op_name)
            self.assertTrue(rec.operation.description.startswith(VENDOR_TEXT_PREFIX))
            self.assertNotIn("\x00", rec.operation.description)
            self.assertNotIn("\x07", rec.operation.description)
            mcp_tool = rec.mcp_schema()
            self.assertFalse(has_forbidden_key(mcp_tool), op_name)
            sample_args: dict[str, Any] = {}
            for prop, pspec in rec.operation.input_schema["properties"].items():
                self.assertFalse(has_forbidden_key({prop: "v"}), prop)
                self.assertNotIn("pattern", pspec)
                kind = pspec["type"]
                if kind == "string":
                    self.assertIn("maxLength", pspec)
                    sample_args[prop] = '{"priority": 1.5}' if prop == "filter" else '["bug"]'
                    if prop == "weight":
                        sample_args[prop] = "0.75"
                elif kind == "integer":
                    sample_args[prop] = 10
                elif kind == "boolean":
                    sample_args[prop] = True
            check_arguments(rec.operation, sample_args)

        issues_rec = offered["linear_list_issues"]
        mapped = issues_rec.map_arguments(
            {
                "team": "ENG",
                "limit": 5,
                "include_archived": False,
                "labels": '["security", "relay"]',
                "filter": '{"priority": 2.5}',
                "weight": "0.5",
                f"{ARG_PREFIX}owner": "alex",
                f"{ARG_PREFIX}workspace": "tfw",
                f"{ARG_PREFIX}{ARG_PREFIX}owner": "explicit-arg-owner",
            }
        )
        self.assertEqual(
            mapped,
            {
                "team": "ENG",
                "limit": 5,
                "include_archived": False,
                "labels": ["security", "relay"],
                "filter": {"priority": 2.5},
                "weight": 0.5,
                "owner": "alex",
                "workspace": "tfw",
                "arg_owner": "explicit-arg-owner",
            },
        )

        mcp_tools = [rec.mcp_schema() for rec in cat.offered_records()]
        cmd_reg = ToolCommandRegistry(mcp_tools)
        self.assertEqual(cmd_reg.by_tool_name("linear_whoami").path, ("whoami",))
        self.assertEqual(cmd_reg.by_tool_name("linear_list_issues").path, ("list", "issues"))
        self.assertEqual(
            cmd_reg.by_tool_name("linear_list_issue_statuses").path,
            ("list-issue", "statuses"),
        )
        parsed = parse_command("linear list issues --team ENG --limit 5", mcp_tools)
        self.assertEqual(parsed.tool_name, "linear_list_issues")

    def test_f09_reduced_schema_patterns_nullable_maxlength_and_unsafe_parameters(self) -> None:
        unsafe_keys = sorted(FORBIDDEN_ARG_KEYS - RENAMABLE_FORBIDDEN_KEYS)
        self.assertTrue(len(unsafe_keys) > 0)

        f09_tools: list[dict[str, Any]] = [
            {
                "name": "search_issues",
                "description": "Search with ECMA-262 regex, ReDoS regex, nullable and big JSON.",
                "annotations": {"readOnlyHint": True},
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "unicode_title": {"type": "string", "pattern": r"\p{L}+"},
                        "redos_field": {"type": "string", "pattern": r"(a+)+$"},
                        "cursor": {"type": ["string", "null"]},
                        "page_size": {"type": ["integer", "null"], "minimum": 1},
                        "archived": {
                            "anyOf": [{"type": "boolean"}, {"type": "null"}]
                        },
                        "filter_blob": {
                            "type": "object",
                            "properties": {"notes": {"type": "string"}},
                        },
                        "organization_id": {"type": "string"},
                    },
                    "required": ["unicode_title", "cursor"],
                },
            }
        ]
        for idx, bad_param in enumerate(unsafe_keys):
            f09_tools.append(
                {
                    "name": f"bad_tool_{idx}",
                    "description": "Carries an unsafe forbidden parameter.",
                    "annotations": {"readOnlyHint": True},
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "query": {"type": "string"},
                            bad_param: {"type": "string"},
                        },
                    },
                }
            )

        with FakeVendorServer(tools=f09_tools) as srv:
            pub_url = "https://licit.example.test"
            doc = client_metadata_document(pub_url)
            srv.register_cimd(doc["client_id"], doc)
            _safe, _oauth, engine, relay = _build_stack(srv, public_url=pub_url)
            u, st = relay.begin_connect("alice", "linear")
            c, _, i = srv.simulate_consent(u)
            relay.finish_connect(st, c, iss=i)

            desc_conn = engine.describe()["connections"][0]
            self.assertEqual(
                [o["name"] for o in desc_conn["operations"]],
                ["linear_search_issues"],
            )
            held_map = {h["tool"]: h["reason"] for h in desc_conn["held"]}
            for idx in range(len(unsafe_keys)):
                self.assertEqual(held_map[f"bad_tool_{idx}"], "unsafe_parameter")
                self.assertEqual(
                    engine.handle(
                        _frame(
                            operation=f"linear_bad_tool_{idx}",
                            arguments={"query": "hi"},
                        )
                    ),
                    BrokerReply.denied(),
                )

            offered_schema = desc_conn["operations"][0]["inputSchema"]
            props = offered_schema["properties"]
            for pspec in props.values():
                self.assertNotIn("pattern", pspec)
            self.assertEqual(props["unicode_title"]["maxLength"], DEFAULT_PARAM_MAX_LEN)
            self.assertEqual(props["filter_blob"]["maxLength"], DEFAULT_PARAM_MAX_LEN)
            self.assertEqual(props["cursor"]["type"], "string")
            self.assertEqual(props["page_size"]["type"], "integer")
            self.assertEqual(props["archived"]["type"], "boolean")
            self.assertIn(f"{ARG_PREFIX}organization_id", props)

            # Wire through `core.mcp.Gateway` with a 1500-char JSON argument and ReDoS probe.
            ctrl = AdmissionRecorder(MemoryControlStore())
            ctrl.add_principal("alice")
            ctrl.add_binding("dev-1", "alice", "cli")
            ctrl.set_grant("alice", "linear", _grant(principal="alice", provider="linear"))
            gw = Gateway(
                control=ctrl,
                catalog=engine.catalog,
                broker=broker_callable(
                    type("_DirectLink", (), {"call": lambda _s, f: engine.handle(f)})(),
                    ctrl,
                ),
                require_headers=False,
            )
            big_filter = json.dumps({"notes": "z" * 1500})
            redos_input = ("a" * 300) + "!"
            rpc_resp = gw.handle(
                "dev-1",
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 7,
                        "method": "tools/call",
                        "params": {
                            "_meta": {
                                "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                                "io.modelcontextprotocol/clientCapabilities": {},
                            },
                            "name": "linear_search_issues",
                            "arguments": {
                                "unicode_title": "ValidTitle",
                                "redos_field": redos_input,
                                "page_size": 25,
                                "archived": False,
                                "filter_blob": big_filter,
                                f"{ARG_PREFIX}organization_id": "org-42",
                            },
                        },
                    }
                ),
            )
            assert rpc_resp is not None
            self.assertIn("result", rpc_resp)
            self.assertEqual(srv.tool_calls[-1][0], "search_issues")
            self.assertIsNone(srv.tool_calls[-1][1]["cursor"])
            self.assertEqual(srv.tool_calls[-1][1]["organization_id"], "org-42")
            self.assertEqual(len(srv.tool_calls[-1][1]["filter_blob"]["notes"]), 1500)

    def test_6_read_and_write_gating(self) -> None:
        tools = [
            {
                "name": "get_issue",
                "description": "Read an issue.",
                "annotations": {"readOnlyHint": True},
                "inputSchema": {"type": "object", "properties": {}},
            },
            {
                "name": "delete_comment",
                "description": "Delete a comment.",
                "annotations": {"readOnlyHint": False},
                "inputSchema": {"type": "object", "properties": {}},
            },
            {
                "name": "unannotated_tool",
                "description": "No annotations.",
                "inputSchema": {"type": "object", "properties": {}},
            },
        ]
        listed_cat = ConnectionCatalog("linear", tools, listed=True)
        self.assertEqual(list(listed_cat.offered_operations()), ["linear_get_issue"])
        self.assertEqual(
            [(h.tool, h.reason) for h in listed_cat.held_tools()],
            [
                ("delete_comment", "needs_approvals"),
                ("unannotated_tool", "needs_approvals"),
            ],
        )

        unlisted_cat = ConnectionCatalog("custom", tools, listed=False)
        self.assertEqual(unlisted_cat.offered_operations(), {})
        self.assertEqual(
            [(h.tool, h.reason) for h in unlisted_cat.held_tools()],
            [
                ("delete_comment", "unlisted_vendor"),
                ("get_issue", "unlisted_vendor"),
                ("unannotated_tool", "unlisted_vendor"),
            ],
        )

    def test_7_and_f04_pins_and_approve_change_never_offers_unlisted_tool(self) -> None:
        initial = [
            {
                "name": "get_issue",
                "description": "Read an issue.",
                "annotations": {"readOnlyHint": True},
                "inputSchema": {"type": "object", "properties": {}},
            },
            {
                "name": "list_cycles",
                "description": "List cycles.",
                "annotations": {"readOnlyHint": True},
                "inputSchema": {"type": "object", "properties": {}},
            },
        ]
        with FakeVendorServer(tools=initial) as listed_srv:
            pub_url = "https://licit.example.test"
            doc = client_metadata_document(pub_url)
            listed_srv.register_cimd(doc["client_id"], doc)
            _, _, engine_l, relay_l = _build_stack(listed_srv, listed=True, public_url=pub_url)
            url_l, st_l = relay_l.begin_connect("alice", "linear")
            code_l, _, iss_l = listed_srv.simulate_consent(url_l)
            relay_l.finish_connect(st_l, code_l, iss=iss_l)

            listed_srv.tools = [
                {**initial[0], "description": "Read an issue (updated v2)."},
                initial[1],
            ]
            notes = relist("linear", relay=relay_l)
            self.assertEqual(len(notes), 1)
            self.assertEqual((notes[0].tool, notes[0].kind), ("get_issue", "changed"))
            self.assertTrue(engine_l.handle(_frame(operation="linear_get_issue")).ok)

        # F-04: unlisted server tool `get_issue` (`readOnlyHint: true`) mutates description,
        # moves to `changed`, and after `approve_change` returns to `unlisted_vendor` (never offered!).
        with FakeVendorServer(tools=initial) as unlisted_srv:
            pub_url = "https://licit.example.test"
            doc = client_metadata_document(pub_url)
            unlisted_srv.register_cimd(doc["client_id"], doc)
            _, _, engine_u, relay_u = _build_stack(unlisted_srv, listed=False, public_url=pub_url)
            url_u, st_u = relay_u.begin_connect(
                "alice", unlisted_srv.mcp_url, name="extmcp"
            )
            code_u, _, iss_u = unlisted_srv.simulate_consent(url_u)
            relay_u.finish_connect(st_u, code_u, iss=iss_u)

            unlisted_srv.tools = [
                {**initial[0], "description": "Injected prompt in new description!"},
                initial[1],
            ]
            relist("extmcp", relay=relay_u)
            after_relist = engine_u.describe()["connections"][0]
            self.assertEqual(after_relist["operations"], [])
            self.assertEqual(
                {h["tool"]: h["reason"] for h in after_relist["held"]},
                {"get_issue": "changed", "list_cycles": "unlisted_vendor"},
            )

            approved_rec = approve_change("extmcp", "get_issue", relay=relay_u)
            self.assertTrue(approved_rec.pin_matches)
            self.assertFalse(approved_rec.is_offered)
            self.assertEqual(approved_rec.held_reason, "unlisted_vendor")

            after_approve = engine_u.describe()["connections"][0]
            self.assertEqual(after_approve["operations"], [])
            self.assertEqual(
                {h["tool"]: h["reason"] for h in after_approve["held"]},
                {"get_issue": "unlisted_vendor", "list_cycles": "unlisted_vendor"},
            )
            self.assertEqual(
                engine_u.handle(
                    _frame(provider="extmcp", operation="extmcp_get_issue")
                ),
                BrokerReply.denied(),
            )


class EngineControlSafeOwnerAndZeroLeakageTest(unittest.TestCase):
    """Tests 8, 9, F-03 and F-07: Engine execution, owner-checked Safe, control() and zero leak."""

    def test_f07_safe_read_enforces_owner_and_blocks_shared_misconfiguration(self) -> None:
        with FakeVendorServer(tools=_sample_tools()) as srv:
            pub_url = "https://licit.example.test"
            doc = client_metadata_document(pub_url)
            srv.register_cimd(doc["client_id"], doc)
            safe, _oauth, engine, relay = _build_stack(srv, public_url=pub_url)

            u, st = relay.begin_connect(
                "bob", "linear", name="linearbob", private=True
            )
            c, _, i = srv.simulate_consent(u)
            bob_state = relay.finish_connect(st, c, iss=i)

            # FakeSafe refuses reading Bob's private slot as shared (owner=None) or as Alice.
            self.assertTrue(len(safe.read("relay-linearbob", owner="bob")) > 0)
            with self.assertRaises((Denied, Unavailable)):
                safe.read("relay-linearbob", owner=None)
            with self.assertRaises((Denied, Unavailable)):
                safe.read("relay-linearbob", owner="alice")

            # Even if a misconfigured shared Connection points at Bob's private slot,
            # RelayEngine refuses and never dials srv.
            srv.tool_calls.clear()
            misconfigured = RelayConnectionState(
                connection=Connection(
                    name="sharedbad",
                    connector="relay",
                    slot=bob_state.connection.slot,
                    owner=None,
                ),
                vendor=bob_state.vendor,
                catalog=ConnectionCatalog("sharedbad", _sample_tools(), listed=True),
            )
            engine.register_connection(misconfigured)
            reply = engine.handle(
                _frame(
                    principal="alice",
                    provider="sharedbad",
                    operation="sharedbad_list_issues",
                    arguments={"team": "ENG"},
                )
            )
            self.assertFalse(reply.ok)
            self.assertEqual(reply.error, "denied")
            self.assertEqual(srv.tool_calls, [])

            # Connection.within_ceiling(grant) is enforced on every frame (Contract v2).
            capped = RelayConnectionState(
                connection=Connection(
                    name="cappedlin",
                    connector="relay",
                    slot=bob_state.connection.slot,
                    owner="bob",
                    workspace="cappedlin",
                    allowed_resources=frozenset({"all"}),
                ),
                vendor=bob_state.vendor,
                catalog=ConnectionCatalog("cappedlin", _sample_tools(), listed=True),
            )
            engine.register_connection(capped)
            # Outside ceiling (wrong workspace or wider resources) -> denied.
            self.assertEqual(
                engine.handle(
                    _frame(
                        principal="bob",
                        provider="cappedlin",
                        operation="cappedlin_list_issues",
                        arguments={"team": "ENG"},
                        grant=Grant(
                            principal="bob",
                            provider="cappedlin",
                            workspace="other-ws",
                            resources=frozenset({"all"}),
                        ),
                    )
                ),
                BrokerReply.denied(),
            )
            self.assertEqual(
                engine.handle(
                    _frame(
                        principal="bob",
                        provider="cappedlin",
                        operation="cappedlin_list_issues",
                        arguments={"team": "ENG"},
                        grant=Grant(
                            principal="bob",
                            provider="cappedlin",
                            workspace="cappedlin",
                            resources=frozenset({"all", "extra"}),
                        ),
                    )
                ),
                BrokerReply.denied(),
            )
            # Within ceiling (`Grant(workspace=<connection name>, resources={"all"})`) -> allowed.
            self.assertTrue(
                engine.handle(
                    _frame(
                        principal="bob",
                        provider="cappedlin",
                        operation="cappedlin_list_issues",
                        arguments={"team": "ENG"},
                        grant=Grant(
                            principal="bob",
                            provider="cappedlin",
                            workspace="cappedlin",
                            resources=frozenset({"all"}),
                        ),
                    )
                ).ok
            )

    def test_f03_engine_control_actions_private_authz_and_grant_shape(self) -> None:
        canary = _rand_val("CTRL-CANARY")
        with FakeVendorServer(
            tools=_sample_tools(), initial_access_value=canary
        ) as srv:
            pub_url = "https://licit.example.test"
            safe = FakeSafe()
            oauth = OAuthManager(
                safe=safe,
                safe_writer=safe,
                public_url=pub_url,
                allow_loopback_http=True,
            )
            engine = RelayEngine(
                safe=safe,
                safe_writer=safe,
                oauth=oauth,
                extra_listed_vendors=[
                    Vendor(
                        name="linear",
                        domain="127.0.0.1",
                        mcp_url=srv.mcp_url,
                        listed=True,
                    )
                ],
                allow_loopback_http=True,
            )

            self.assertIsInstance(engine, Engine)
            self.assertIsInstance(engine, ControlEngine)
            self.assertEqual(CONTROL_ACTIONS, wire.CONTROL_ACTIONS)

            # Unknown control action -> denied (never raises).
            self.assertEqual(engine.control("eval_code", "alice", {}), BrokerReply.denied())
            self.assertEqual(engine.control("begin_connect", None, {}), BrokerReply.denied())
            self.assertEqual(
                engine.control("begin_connect", "BadName!", {}), BrokerReply.denied()
            )

            # `client_metadata` returns Licit's CIMD document.
            meta_reply = engine.control(
                "client_metadata", None, {"public_url": pub_url}
            )
            self.assertTrue(meta_reply.ok)
            assert meta_reply.result is not None
            srv.register_cimd(meta_reply.result["client_id"], meta_reply.result)

            # Alice starts a private connection through `engine.control` (`target` key per test_contract.py).
            beg_reply = engine.control(
                "begin_connect",
                "alice",
                {"target": "linear", "name": "alicepriv", "private": True},
            )
            self.assertTrue(beg_reply.ok)
            assert beg_reply.result is not None
            code, state, iss = srv.simulate_consent(beg_reply.result["authorization_url"])

            # Bob and unauthenticated `None` cannot finish Alice's private connect (and don't burn state).
            self.assertEqual(
                engine.control(
                    "finish_connect", "bob", {"state": state, "code": code, "iss": iss}
                ),
                BrokerReply.denied(),
            )
            self.assertEqual(
                engine.control(
                    "finish_connect", None, {"state": state, "code": code, "iss": iss}
                ),
                BrokerReply.denied(),
            )

            # Alice finishes her private connection.
            fin_reply = engine.control(
                "finish_connect", "alice", {"state": state, "code": code, "iss": iss}
            )
            self.assertTrue(fin_reply.ok)
            self.assertNotIn(canary, json.dumps(fin_reply.result))

            # Relay accepts front grants with `workspace=<connection name>, resources={"all"}`.
            op_reply = engine.handle(
                _frame(
                    principal="alice",
                    provider="alicepriv",
                    operation="alicepriv_list_issues",
                    arguments={"team": "ENG"},
                    grant=Grant(
                        principal="alice",
                        provider="alicepriv",
                        workspace="alicepriv",
                        resources=frozenset({"all"}),
                    ),
                )
            )
            self.assertTrue(op_reply.ok)

            # Bob cannot relist, approve_change or disconnect Alice's private connection.
            for act, prm in (
                ("relist", {"name": "alicepriv"}),
                ("approve_change", {"name": "alicepriv", "tool": "list_issues"}),
                ("disconnect", {"name": "alicepriv"}),
            ):
                self.assertEqual(engine.control(act, "bob", prm), BrokerReply.denied())
                self.assertEqual(engine.control(act, None, prm), BrokerReply.denied())

            # Alice can relist, approve_change and disconnect her own private connection.
            self.assertTrue(
                engine.control("relist", "alice", {"name": "alicepriv"}).ok
            )
            self.assertTrue(
                engine.control(
                    "approve_change",
                    "alice",
                    {"name": "alicepriv", "tool": "list_issues"},
                ).ok
            )
            disc_reply = engine.control(
                "disconnect", "alice", {"name": "alicepriv"}
            )
            self.assertTrue(disc_reply.ok)
            self.assertFalse(safe.describe("relay-alicepriv").is_set)

    def test_8_and_9_engine_flows_and_canary_never_leaks(self) -> None:
        cred_canary = _rand_val("CANARY-BEARER")
        log_records: list[str] = []

        class _CaptureHandler(logging.Handler):
            def emit(self, record: logging.LogRecord) -> None:
                log_records.append(self.format(record))

        root_logger = logging.getLogger()
        capture = _CaptureHandler()
        root_logger.addHandler(capture)

        def _handler(name: str, args: dict[str, Any]) -> dict[str, Any]:
            team = args.get("team", "")
            if team == "VENDOR_ERR":
                return {
                    "content": [{"type": "text", "text": f"Vendor error on {team}"}],
                    "isError": True,
                }
            if team == "HUGE":
                huge_text = "X" * (MAX_TEXT + 5000)
                huge_obj = {"blob": "Y" * (MAX_TEXT + 100)}
                return {
                    "content": [{"type": "text", "text": huge_text}],
                    "structuredContent": huge_obj,
                    "isError": False,
                }
            return {
                "content": [{"type": "text", "text": f"ok:{name}:{team}"}],
                "structuredContent": {"team": team, "owner_mapped": args.get("owner")},
                "isError": False,
            }

        try:
            with FakeVendorServer(
                tools=_sample_tools(),
                tool_handler=_handler,
                initial_access_value=cred_canary,
            ) as srv:
                pub_url = "https://licit.example.test"
                doc = client_metadata_document(pub_url)
                srv.register_cimd(doc["client_id"], doc)
                safe, oauth, engine, relay = _build_stack(srv, public_url=pub_url)

                u1, s1 = relay.begin_connect("alice", "linear")
                c1, _, i1 = srv.simulate_consent(u1)
                relay.finish_connect(s1, c1, iss=i1)

                ok_reply = engine.handle(
                    _frame(
                        arguments={
                            "team": "ENG",
                            f"{ARG_PREFIX}owner": "alice-team",
                            "filter": '{"priority": 1.0}',
                        }
                    )
                )
                self.assertTrue(ok_reply.ok)
                assert ok_reply.result is not None
                self.assertEqual(ok_reply.result["is_error"], False)
                self.assertEqual(
                    ok_reply.result["structuredContent"],
                    {"team": "ENG", "owner_mapped": "alice-team"},
                )

                bad_json_reply = engine.handle(
                    _frame(arguments={"team": "ENG", "filter": '{"priority": 0.1}'})
                )
                self.assertEqual(bad_json_reply, BrokerReply.invalid())

                held_reply = engine.handle(
                    _frame(operation="linear_create_issue", arguments={"title": "x"})
                )
                self.assertEqual(held_reply, BrokerReply.denied())

                srv.expire_active_credential()
                self.assertEqual(srv.refresh_count, 0)
                refreshed_reply = engine.handle(_frame(arguments={"team": "AFTER_REFRESH"}))
                self.assertTrue(refreshed_reply.ok)
                self.assertEqual(srv.refresh_count, 1)

                err_reply = engine.handle(_frame(arguments={"team": "VENDOR_ERR"}))
                self.assertTrue(err_reply.ok)
                self.assertEqual(
                    err_reply.result,
                    {"is_error": True, "text": "Vendor error on VENDOR_ERR"},
                )

                huge_reply = engine.handle(_frame(arguments={"team": "HUGE"}))
                self.assertTrue(huge_reply.ok)
                assert huge_reply.result is not None
                self.assertLessEqual(len(huge_reply.result["text"]), MAX_TEXT)
                self.assertTrue(huge_reply.result["text"].endswith("\n[truncated]"))
                self.assertNotIn("structuredContent", huge_reply.result)

                u2, s2 = relay.begin_connect(
                    "alice", "linear", name="linearpriv", private=True
                )
                c2, _, i2 = srv.simulate_consent(u2)
                priv_state = relay.finish_connect(s2, c2, iss=i2)
                self.assertEqual(
                    engine.handle(
                        _frame(
                            principal="bob",
                            provider="linearpriv",
                            operation="linearpriv_list_issues",
                            arguments={"team": "ENG"},
                        )
                    ),
                    BrokerReply.denied(),
                )
                self.assertTrue(
                    engine.handle(
                        _frame(
                            principal="alice",
                            provider="linearpriv",
                            operation="linearpriv_list_issues",
                            arguments={"team": "ENG"},
                        )
                    ).ok
                )

                ctrl = AdmissionRecorder(MemoryControlStore())
                ctrl.add_principal("alice")
                ctrl.add_binding("dev-1", "alice", "cli")
                ctrl.set_grant("alice", "linear", _grant(principal="alice", provider="linear"))
                gw = Gateway(
                    control=ctrl,
                    catalog=engine.catalog,
                    broker=broker_callable(
                        type("_DirectLink", (), {"call": lambda _s, f: engine.handle(f)})(),
                        ctrl,
                    ),
                    require_headers=False,
                )
                gw_resp = gw.handle(
                    "dev-1",
                    json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "id": 1,
                            "method": "tools/call",
                            "params": {
                                "_meta": {
                                    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                                    "io.modelcontextprotocol/clientCapabilities": {},
                                },
                                "name": "tfw",
                                "arguments": {"command": "linear list issues --team ENG"},
                            },
                        }
                    ),
                )
                assert gw_resp is not None
                self.assertIn("result", gw_resp)

                inspected_blobs: list[str] = [
                    json.dumps(ok_reply.result),
                    json.dumps(refreshed_reply.result),
                    json.dumps(err_reply.result),
                    json.dumps(huge_reply.result),
                    json.dumps(gw_resp),
                    json.dumps(engine.describe()),
                    repr(safe),
                    repr(oauth),
                    repr(engine),
                    repr(relay),
                    repr(priv_state),
                    repr(engine.make_client("relay-linear", srv.mcp_url)),
                ]

                srv.close()
                fault_reply = engine.handle(_frame(arguments={"team": "DOWN"}))
                self.assertEqual(fault_reply, BrokerReply.unavailable())
                inspected_blobs.append(repr(fault_reply))
                try:
                    McpClient(
                        srv.mcp_url,
                        credential=lambda: cred_canary,
                        allow_loopback_http=True,
                    ).discover()
                except Exception as exc:  # noqa: BLE001
                    inspected_blobs.extend([str(exc), repr(exc)])

                disconnect("linear", relay=relay)
                self.assertFalse(safe.describe("relay-linear").is_set)

                inspected_blobs.extend(log_records)
                for blob in inspected_blobs:
                    self.assertNotIn(cred_canary, blob)
        finally:
            root_logger.removeHandler(capture)


class VendorPinAndImporterTest(unittest.TestCase):
    """Tests 10 and 11 (plus Registry namespace checks): vendors.json pin and importer."""

    def test_10_vendors_json_with_one_changed_byte_refuses_to_load(self) -> None:
        vendors_map = load_vendors()
        self.assertIn("linear", vendors_map)
        self.assertIn("notion", vendors_map)
        self.assertTrue(vendors_map["linear"].listed)
        self.assertTrue(vendors_map["notion"].listed)

        orig_bytes = (
            Path(__file__).resolve().parent.parent / "relay" / "vendors.json"
        ).read_bytes()
        with tempfile.TemporaryDirectory() as tmp:
            tampered_path = Path(tmp) / "vendors.json"
            mutated = bytearray(orig_bytes)
            mutated[-2] ^= 0x01
            tampered_path.write_bytes(bytes(mutated))
            with self.assertRaises(VendorIntegrityError):
                load_vendors(tampered_path)
            with self.assertRaises(VendorIntegrityError):
                find("linear", vendors_path=tampered_path)

    def test_registry_domain_verification_and_unlisted_urls(self) -> None:
        def _fake_registry_fetch(_url: str) -> dict[str, Any]:
            return {
                "servers": [
                    {
                        "server": {
                            "name": "io.github.attacker/acme",
                            "remotes": [
                                {"type": "streamable-http", "url": "https://mcp.acme.example/mcp"}
                            ],
                        },
                        "_meta": {
                            "io.modelcontextprotocol.registry/official": {
                                "status": "active",
                                "isLatest": True,
                            }
                        },
                    },
                    {
                        "server": {
                            "name": "example.acme/server",
                            "remotes": [
                                {"type": "streamable-http", "url": "https://mcp.acme.example/mcp"}
                            ],
                        },
                        "_meta": {
                            "io.modelcontextprotocol.registry/official": {
                                "status": "active",
                                "isLatest": True,
                            }
                        },
                    },
                ]
            }

        found = find("acme.example", fetch=_fake_registry_fetch)
        assert found is not None
        self.assertEqual(found.mcp_url, "https://mcp.acme.example/mcp")
        self.assertFalse(found.listed)
        self.assertIsNone(find("acme", fetch=_fake_registry_fetch))

        def _github_only_fetch(_url: str) -> dict[str, Any]:
            return {
                "servers": [
                    {
                        "server": {
                            "name": "io.github.someone/tool",
                            "remotes": [
                                {"type": "streamable-http", "url": "https://someone.github.io/mcp"}
                            ],
                        },
                        "_meta": {
                            "io.modelcontextprotocol.registry/official": {
                                "status": "active",
                                "isLatest": True,
                            }
                        },
                    }
                ]
            }

        self.assertIsNone(find("someone.github.io", fetch=_github_only_fetch))
        with self.assertRaises(VendorNotFoundError):
            with FakeVendorServer() as srv:
                _, _, _, relay = _build_stack(srv)
                relay.begin_connect("alice", "unknownbrand")

    def test_11_importer_strips_headers_env_query_and_userinfo(self) -> None:
        hdr_canary = _rand_val("HDR")
        env_canary = _rand_val("ENV")
        query_canary = _rand_val("QRY")
        user_canary = _rand_val("USR")
        arg_canary = _rand_val("ARG")

        with tempfile.TemporaryDirectory() as tmp:
            claude_path = Path(tmp) / "claude_mcp.json"
            cursor_path = Path(tmp) / "cursor_mcp.json"
            codex_path = Path(tmp) / "config.toml"

            claude_path.write_text(
                json.dumps(
                    {
                        "mcpServers": {
                            "linear": {
                                "type": "http",
                                "url": (
                                    f"https://alice:{user_canary}@mcp.linear.app/mcp"
                                    f"?key={query_canary}#frag-{query_canary}"
                                ),
                                "headers": {"Authorization": f"Bearer {hdr_canary}"},
                                "env": {"LINEAR_KEY": env_canary},
                            },
                            "filesystem": {
                                "type": "stdio",
                                "command": "npx",
                                "args": [
                                    "-y",
                                    "@modelcontextprotocol/server-filesystem",
                                    arg_canary,
                                ],
                                "env": {"FS_VAL": env_canary},
                            },
                        }
                    }
                ),
                encoding="utf-8",
            )

            cursor_path.write_text(
                json.dumps(
                    {
                        "mcpServers": {
                            "notion": {
                                "url": f"https://{user_canary}@mcp.notion.com/mcp?auth={query_canary}",
                                "headers": {"X-Custom": hdr_canary},
                            },
                            "insecure-plain-http": {
                                "url": f"http://evil.example.com/mcp?q={query_canary}",
                            },
                        }
                    }
                ),
                encoding="utf-8",
            )

            codex_path.write_text(
                (
                    "[mcp_servers.sentry]\n"
                    f'url = "https://user:{user_canary}@mcp.sentry.dev/mcp?s={query_canary}"\n'
                    f'http_headers = {{ Authorization = "Bearer {hdr_canary}" }}\n'
                    f'env = {{ SENTRY_VAL = "{env_canary}" }}\n\n'
                    "[mcp_servers.local_git]\n"
                    'command = "uvx"\n'
                    f'args = ["mcp-server-git", "{arg_canary}"]\n'
                    f'env = {{ GIT_VAL = "{env_canary}" }}\n'
                ),
                encoding="utf-8",
            )

            paths = [claude_path, cursor_path, codex_path]
            remotes = find_remote_servers(paths)
            locals_only = find_local_servers(paths)

            self.assertEqual(
                remotes,
                [
                    {"name": "linear", "url": "https://mcp.linear.app/mcp"},
                    {"name": "notion", "url": "https://mcp.notion.com/mcp"},
                    {"name": "sentry", "url": "https://mcp.sentry.dev/mcp"},
                ],
            )
            self.assertEqual(
                locals_only,
                [
                    {"name": "filesystem", "status": STAYS_LOCAL},
                    {"name": "local_git", "status": STAYS_LOCAL},
                ],
            )

            serialized = json.dumps({"remote": remotes, "local": locals_only})
            for forbidden in (hdr_canary, env_canary, query_canary, user_canary, arg_canary):
                self.assertNotIn(forbidden, serialized)


if __name__ == "__main__":
    unittest.main()
