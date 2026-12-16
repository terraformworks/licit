"""Unit tests for the read-only Linear connector and webhook verifier.

Inferred · Linear builder, 14 Dec 2026. Runs in-process against LinearFake and
in-process HTTP stubs. Never touches the network or real credentials.
"""

import email.message
import io
import json
import os
import re
import time
import unittest
import urllib.request
import urllib.response
from unittest import mock

from connectors import base as connector_base
from connectors.base import (
    MAX_TEXT,
    Denied,
    FakeTransport,
    Grant,
    HttpTransport,
    Invalid,
    Unavailable,
)
from connectors.fakes.linear_fake import (
    TEAM_BLD_ID,
    TEAM_SEC_ID,
    LinearFake,
    default_issues,
    sign_raw_webhook,
    sign_webhook,
)
from connectors.linear import (
    BASE_URL,
    MAX_LABELS,
    MAX_SHORT_TEXT,
    SECRET_ENV,
    WEBHOOK_SECRET_ENV,
    LinearConnector,
    _sanitize_text,
    verify_webhook,
)

_EMAIL_RE = re.compile(
    r"[A-Za-z0-9._%+-]{1,64}(?:@|%40|%2540|\uff20)[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24}(?![A-Za-z])",
    re.IGNORECASE,
)

PLANTED_AT = "TFW_PLANTED_AT_1"
PLANTED_WH = "TFW_PLANTED_WH_1"


class _HeaderRecordingTransport(FakeTransport):
    """Wraps FakeTransport to also capture any headers argument passed to send()."""

    def __init__(self, handler):
        super().__init__(handler)
        self.headers_seen = []

    def send(self, method, path, *, query=None, body=None, headers=None):
        self.headers_seen.append(headers)
        return super().send(method, path, query=query, body=body, headers=headers)


def _pilot_grant(
    *,
    workspace="org-tfw-pilot",
    resources=frozenset({TEAM_BLD_ID}),
    provider="linear",
):
    return Grant(
        principal="vision-alex",
        provider=provider,
        workspace=workspace,
        resources=resources,
    )


class LinearConnectorTests(unittest.TestCase):
    def setUp(self):
        self.fake = LinearFake()
        self.transport = _HeaderRecordingTransport(self.fake)
        self.connector = LinearConnector(self.transport)
        self.grant = _pilot_grant()

    def test_operations_are_read_only(self):
        ops = self.connector.operations()
        self.assertEqual(set(ops), {"linear_issues_list", "linear_issue_read"})
        for op in ops.values():
            self.assertFalse(op.effect)

    def test_grant_rejects_string_resources(self):
        with self.assertRaises(TypeError):
            Grant(
                principal="vision-alex",
                provider="linear",
                workspace="org-tfw-pilot",
                resources="BLDX",
            )

    def test_empty_team_grant_denies_before_any_network_call(self):
        empty_grant = _pilot_grant(resources=frozenset())
        with self.assertRaises(Denied):
            self.connector.call(empty_grant, "linear_issues_list", {"team": "BLD"})
        with self.assertRaises(Denied):
            self.connector.call(empty_grant, "linear_issue_read", {"identifier": "BLD-1"})
        self.assertEqual(self.transport.requests, [])

    def test_live_factory_configures_http_transport_without_reading_secret(self):
        prior = os.environ.pop(SECRET_ENV, None)
        try:
            conn = LinearConnector.live()
            self.assertIsInstance(conn, LinearConnector)
            self.assertIsInstance(conn.transport, HttpTransport)
            self.assertEqual(conn.transport.base_url, BASE_URL)
            self.assertEqual(conn.transport.secret_env, SECRET_ENV)
            self.assertEqual(conn.transport.scheme, "Bearer")
        finally:
            if prior is not None:
                os.environ[SECRET_ENV] = prior

    def test_http_transport_refuses_redirects_and_keeps_auth_unredirected(self):
        self.assertTrue(
            any(
                isinstance(handler, connector_base._RefuseRedirects)
                for handler in connector_base._OPENER.handlers
            )
        )
        captured = {"calls": 0}
        created_responses = []

        class _StubRedirectHTTPSHandler(urllib.request.HTTPSHandler):
            def https_open(self, req):
                captured["calls"] += 1
                captured["url"] = req.full_url
                captured["headers"] = dict(req.header_items())
                captured["unredirected"] = dict(req.unredirected_hdrs)
                hdrs = email.message.Message()
                hdrs["Location"] = "http://attacker.example/steal"
                resp = urllib.response.addinfourl(io.BytesIO(b""), hdrs, req.full_url, code=302)
                resp.msg = "Found"
                created_responses.append(resp)
                return resp

        opener = urllib.request.build_opener(
            _StubRedirectHTTPSHandler,
            connector_base._RefuseRedirects,
        )
        prior = os.environ.get(SECRET_ENV)
        os.environ[SECRET_ENV] = PLANTED_AT
        try:
            with mock.patch.object(connector_base, "_OPENER", opener):
                conn = LinearConnector.live()
                with self.assertRaises(Unavailable):
                    conn.call(self.grant, "linear_issues_list", {"team": "BLD"})
        finally:
            for resp in created_responses:
                resp.close()
            if prior is None:
                os.environ.pop(SECRET_ENV, None)
            else:
                os.environ[SECRET_ENV] = prior

        self.assertEqual(captured["calls"], 1)
        self.assertEqual(captured["url"], "https://api.linear.app/graphql")
        self.assertIn("Authorization", captured["unredirected"])
        self.assertEqual(captured["unredirected"]["Authorization"], f"Bearer {PLANTED_AT}")

    def test_live_factory_supports_oauth_bearer_and_personal_key_scheme(self):
        planted_pk = "TFW_PLANTED_PK_1"
        captured_headers = []
        created_responses = []

        class _StubOkHTTPSHandler(urllib.request.HTTPSHandler):
            def https_open(self, req):
                captured_headers.append(dict(req.unredirected_hdrs))
                body = json.dumps(
                    {
                        "data": {
                            "organization": {"id": "org-tfw-pilot"},
                            "teams": {"nodes": [{"id": TEAM_BLD_ID, "key": "BLD"}]},
                            "issues": {"nodes": []},
                        }
                    }
                ).encode("utf-8")
                hdrs = email.message.Message()
                hdrs["Content-Type"] = "application/json"
                resp = urllib.response.addinfourl(io.BytesIO(body), hdrs, req.full_url, code=200)
                resp.msg = "OK"
                created_responses.append(resp)
                return resp

        opener = urllib.request.build_opener(
            _StubOkHTTPSHandler,
            connector_base._RefuseRedirects,
        )
        try:
            with mock.patch.object(connector_base, "_OPENER", opener):
                oauth_conn = LinearConnector.live(credential=lambda: PLANTED_AT)
                self.assertEqual(oauth_conn.transport.scheme, "Bearer")
                oauth_res = oauth_conn.call(self.grant, "linear_issues_list", {"team": "BLD"})
                self.assertEqual(oauth_res["issues"], [])

                personal_conn = LinearConnector.live(scheme="", credential=lambda: planted_pk)
                self.assertEqual(personal_conn.transport.scheme, "")
                personal_res = personal_conn.call(self.grant, "linear_issues_list", {"team": "BLD"})
                self.assertEqual(personal_res["issues"], [])
        finally:
            for resp in created_responses:
                resp.close()

        self.assertEqual(
            [item["Authorization"] for item in captured_headers],
            [f"Bearer {PLANTED_AT}", planted_pk],
        )

        for bad_scheme in ("Basic", "Token", "Bearer\r\nX-Test: 1", "bearer", None):
            with self.subTest(scheme=bad_scheme), self.assertRaises(ValueError):
                LinearConnector.live(scheme=bad_scheme)

    def test_issues_list_happy_path_default_open_and_all_and_limit(self):
        result = self.connector.call(self.grant, "linear_issues_list", {"team": "BLD"})
        self.assertEqual(result["team"], "BLD")
        self.assertEqual(result["state"], "open")
        self.assertEqual([item["identifier"] for item in result["issues"]], ["BLD-1", "BLD-2"])

        first = result["issues"][0]
        self.assertEqual(
            set(first),
            {"identifier", "title", "state", "priority", "assignee", "updatedAt", "url"},
        )
        self.assertEqual(first["state"], "In Progress")
        self.assertEqual(first["priority"], 2)
        self.assertEqual(first["assignee"], "Alex")
        self.assertEqual(first["updatedAt"], "2026-12-14T06:00:00.000Z")
        self.assertTrue(first["url"].startswith("https://linear.app/"))
        self.assertIsNone(result["issues"][1]["assignee"])

        all_result = self.connector.call(
            self.grant,
            "linear_issues_list",
            {"team": "BLD", "state": "all", "limit": 3},
        )
        self.assertEqual(all_result["state"], "all")
        self.assertEqual(
            [item["identifier"] for item in all_result["issues"]],
            ["BLD-1", "BLD-2", "BLD-3"],
        )

    def test_issue_read_happy_path_uses_first_20_newest_comments_in_chronological_order(self):
        result = self.connector.call(self.grant, "linear_issue_read", {"identifier": "BLD-1"})
        self.assertEqual(
            set(result),
            {
                "identifier",
                "title",
                "description",
                "state",
                "labels",
                "assignee",
                "url",
                "comments",
            },
        )
        self.assertEqual(result["identifier"], "BLD-1")
        self.assertEqual(result["state"], "In Progress")
        self.assertEqual(result["labels"], ["pilot", "gateway"])
        self.assertEqual(result["assignee"], "Alex")
        self.assertTrue(result["description"].endswith("\n[truncated]"))
        self.assertEqual(len(result["description"]), MAX_TEXT + len("\n[truncated]"))

        comments = result["comments"]
        self.assertEqual(len(comments), 20)
        self.assertEqual(comments[0]["createdAt"], "2026-12-14T00:06:00.000Z")
        self.assertEqual(comments[-1]["createdAt"], "2026-12-14T00:25:00.000Z")
        self.assertTrue(comments[-1]["body"].endswith("\n[truncated]"))
        self.assertEqual(comments[0]["author"], "Alex")
        self.assertIsNone(comments[1]["author"])

        # Confirm the query requests first: 20 (Relay newest-first) rather than last: 20.
        _, gql, _ = self.fake.queries[-1]
        self.assertIn("comments(first: 20, orderBy: createdAt)", gql)

    def test_organization_checked_on_every_query_without_cache(self):
        first = self.connector.call(self.grant, "linear_issues_list", {"team": "BLD"})
        self.assertEqual(len(first["issues"]), 2)
        self.assertEqual(self.fake.operations, ["ListIssues"])

        # Token swaps to another workspace between calls: must immediately deny.
        self.fake.organization_id = "org-other"
        with self.assertRaises(Denied) as ctx:
            self.connector.call(self.grant, "linear_issues_list", {"team": "BLD"})
        self.assertEqual(ctx.exception.args, ())
        with self.assertRaises(Denied):
            self.connector.call(self.grant, "linear_issue_read", {"identifier": "BLD-1"})
        self.assertEqual(self.fake.operations, ["ListIssues", "ListIssues", "ReadIssue"])

    def test_renamed_team_key_cannot_bypass_team_uuid_grant(self):
        # Admin renames BLD -> OLD and private team SEC (TEAM_SEC_ID) -> BLD.
        renamed_teams = [
            {"id": TEAM_BLD_ID, "key": "OLD", "name": "Build"},
            {"id": TEAM_SEC_ID, "key": "BLD", "name": "Security"},
        ]
        sec_issue = default_issues()[-1]
        sec_issue["identifier"] = "BLD-1"
        sec_issue["team"] = {"id": TEAM_SEC_ID, "key": "BLD", "name": "Security"}
        fake = LinearFake(teams=renamed_teams, issues=[sec_issue])
        conn = LinearConnector(FakeTransport(fake))

        with self.assertRaises(Denied):
            conn.call(self.grant, "linear_issues_list", {"team": "BLD"})
        with self.assertRaises(Denied):
            conn.call(self.grant, "linear_issue_read", {"identifier": "BLD-1"})

    def test_wrong_provider_or_unknown_operation_raises_denied(self):
        with self.assertRaises(Denied):
            self.connector.call(
                _pilot_grant(provider="notion"),
                "linear_issues_list",
                {"team": "BLD"},
            )
        with self.assertRaises(Denied):
            self.connector.call(self.grant, "linear_issue_create", {"team": "BLD"})

    def test_ungranted_team_ungranted_issue_and_missing_issue_give_same_denied(self):
        with self.assertRaises(Denied) as ungranted_team:
            self.connector.call(self.grant, "linear_issues_list", {"team": "SEC"})
        with self.assertRaises(Denied) as ungranted_issue:
            self.connector.call(self.grant, "linear_issue_read", {"identifier": "SEC-1"})
        with self.assertRaises(Denied) as missing_issue:
            self.connector.call(self.grant, "linear_issue_read", {"identifier": "BLD-999"})

        # Provider returning a foreign team id under a granted key must also deny identically.
        mismatched = default_issues()[0]
        mismatched["identifier"] = "BLD-77"
        mismatched["number"] = 77
        mismatched["team"] = {"id": TEAM_SEC_ID, "key": "BLD", "name": "Security"}
        self.fake.queue_response(
            200,
            {
                "data": {
                    "organization": {"id": "org-tfw-pilot"},
                    "issues": {"nodes": [mismatched]},
                }
            },
        )
        with self.assertRaises(Denied) as foreign_team:
            self.connector.call(self.grant, "linear_issue_read", {"identifier": "BLD-77"})

        for ctx in (ungranted_team, ungranted_issue, missing_issue, foreign_team):
            self.assertIs(type(ctx.exception), Denied)
            self.assertEqual(ctx.exception.args, ())
            self.assertEqual(str(ctx.exception), "")

    def test_extra_or_malformed_arguments_raise_invalid(self):
        bad_calls = [
            ("linear_issues_list", {}),
            ("linear_issues_list", {"team": "BLD", "extra": "nope"}),
            ("linear_issues_list", {"team": "bld"}),
            ("linear_issues_list", {"team": "A"}),
            ("linear_issues_list", {"team": "TOOLONG"}),
            ("linear_issues_list", {"team": "BLD-1"}),
            ("linear_issues_list", {"team": "BLD", "state": "closed"}),
            ("linear_issues_list", {"team": "BLD", "limit": 0}),
            ("linear_issues_list", {"team": "BLD", "limit": 51}),
            ("linear_issues_list", {"team": "BLD", "limit": True}),
            ("linear_issues_list", {"team": "BLD", "limit": "10"}),
            ("linear_issue_read", {}),
            ("linear_issue_read", {"identifier": "BLD-1", "extra": 1}),
            ("linear_issue_read", {"identifier": "bld-1"}),
            ("linear_issue_read", {"identifier": "BLD"}),
            ("linear_issue_read", {"identifier": "A-1"}),
            ("linear_issue_read", {"identifier": "BLD-1234567"}),
            ("linear_issue_read", {"identifier": "BLD-abc"}),
        ]
        for op_name, args in bad_calls:
            with self.subTest(op=op_name, args=args), self.assertRaises(Invalid):
                self.connector.call(self.grant, op_name, args)

    def test_provider_graphql_errors_http_errors_and_rate_limiting_raise_unavailable(self):
        faults = [
            (200, {"errors": [{"message": "Internal error"}]}),
            (
                200,
                {
                    "errors": [
                        {
                            "message": "Rate limit exceeded",
                            "extensions": {"code": "RATELIMITED"},
                        }
                    ]
                },
            ),
            (400, {"errors": [{"message": "Bad request"}]}),
            (401, {"errors": [{"message": "Authentication required"}]}),
            (403, {"errors": [{"message": "Forbidden"}]}),
            (429, {"errors": [{"message": "Too many requests"}]}),
            (500, {"errors": [{"message": "Server error"}]}),
            (503, None),
            (200, {"data": None}),
            (200, {"data": {"organization": {}}}),
            (200, ["not", "a", "dict"]),
        ]
        for status, payload in faults:
            with self.subTest(status=status, payload=payload):
                self.fake.queue_response(status, payload)
                with self.assertRaises(Unavailable):
                    self.connector.call(self.grant, "linear_issues_list", {"team": "BLD"})

    def test_hostile_projection_fields_are_bounded_scrubbed_and_safe(self):
        hostile_list_issue = {
            "identifier": "BLD-5",
            "title": "Normal title",
            "priority": float("nan"),
            "updatedAt": "2026-12-14 " + ("z" * 200_000),
            "url": "https://[linear.app/x",
            "team": {"id": TEAM_BLD_ID, "key": "BLD"},
            "state": {"name": "owner@example.com " + ("s" * 500), "type": "started"},
            "assignee": {"displayName": "A" * 500},
        }
        self.fake.queue_response(
            200,
            {
                "data": {
                    "organization": {"id": "org-tfw-pilot"},
                    "teams": {"nodes": [{"id": TEAM_BLD_ID, "key": "BLD"}]},
                    "issues": {"nodes": [hostile_list_issue]},
                }
            },
        )
        listed = self.connector.call(self.grant, "linear_issues_list", {"team": "BLD"})
        item = listed["issues"][0]
        self.assertIsNone(item["priority"])
        self.assertIsNone(item["updatedAt"])
        self.assertEqual(item["url"], "")
        self.assertLessEqual(len(item["state"]), MAX_SHORT_TEXT)
        self.assertNotIn("owner@example.com", item["state"])
        self.assertLessEqual(len(item["assignee"]), MAX_SHORT_TEXT)
        json.dumps(listed, allow_nan=False)

        hostile_read_issue = {
            "identifier": "BLD-5",
            "title": "Read title",
            "description": "Body",
            "url": "https://[linear.app/x",
            "team": {"id": TEAM_BLD_ID, "key": "BLD"},
            "state": {"name": "In Progress"},
            "labels": {
                "nodes": [{"name": f"lbl-{i} owner@example.com " + ("L" * 500)} for i in range(80)]
            },
            "assignee": {"displayName": "Alex"},
            "comments": {
                "nodes": [
                    {
                        "createdAt": "not-an-iso-date" + ("9" * 10_000),
                        "body": "hello",
                        "user": {"displayName": "Alex"},
                    }
                ]
            },
        }
        self.fake.queue_response(
            200,
            {
                "data": {
                    "organization": {"id": "org-tfw-pilot"},
                    "issues": {"nodes": [hostile_read_issue]},
                }
            },
        )
        read = self.connector.call(self.grant, "linear_issue_read", {"identifier": "BLD-5"})
        self.assertEqual(read["url"], "")
        self.assertEqual(len(read["labels"]), MAX_LABELS)
        for label in read["labels"]:
            self.assertLessEqual(len(label), MAX_SHORT_TEXT)
            self.assertNotIn("owner@example.com", label)
        self.assertIsNone(read["comments"][0]["createdAt"])

        # Mismatched identifier or email in identifier must raise Unavailable.
        for bad_id in ("BLD-99", "owner@example.com"):
            bad_issue = dict(hostile_read_issue, identifier=bad_id)
            self.fake.queue_response(
                200,
                {
                    "data": {
                        "organization": {"id": "org-tfw-pilot"},
                        "issues": {"nodes": [bad_issue]},
                    }
                },
            )
            with self.assertRaises(Unavailable):
                self.connector.call(self.grant, "linear_issue_read", {"identifier": "BLD-5"})

    def test_results_never_contain_emails_or_attachment_urls_and_regex_is_linear(self):
        listed = self.connector.call(self.grant, "linear_issues_list", {"team": "BLD"})
        read = self.connector.call(self.grant, "linear_issue_read", {"identifier": "BLD-1"})

        for payload in (listed, read):
            serialized = json.dumps(payload)
            self.assertNotIn("uploads.linear.app", serialized.lower())
            self.assertNotIn("uploads%2elinear%2eapp", serialized.lower())
            self.assertNotIn("attachments", serialized)
            self.assertIsNone(_EMAIL_RE.search(serialized))

        for _, gql, _ in self.fake.queries:
            self.assertNotIn("email", gql)
            self.assertNotIn("attachments", gql)

        # Direct redaction checks including all review probe strings (R2 & finding 16).
        probes = [
            "https://portal.test/path/to/login%2Fcontinue%3Femail%3Dalex%40example.com",
            "_alex@example.com_",
            "alex@example.com_ now",
            "alex%2540example.com",
            ("a" * 70) + "@example.com",
            "alex%40example.com",
            "alex\uff20example.com",
            "//uploads.linear.app/o/1/a.png",
            "https%3A%2F%2Fuploads.linear.app%2Fo%2F2%2Fb.png",
            "https://uploads%2Elinear%2Eapp/o/3/c.png",
        ]
        for probe in probes:
            with self.subTest(probe=probe):
                scrubbed = _sanitize_text(probe)
                self.assertIsNone(_EMAIL_RE.search(scrubbed))
                self.assertNotIn("example.com", scrubbed.lower())
                self.assertNotIn("uploads.linear.app", scrubbed.lower())
                self.assertNotIn("uploads%2elinear%2eapp", scrubbed.lower())

        # Linear-time bound on 64 KB hostile input without '@' or '.'.
        hostile_64k = "a" * 65_536
        start = time.monotonic()
        _sanitize_text(hostile_64k)
        self.assertLess(time.monotonic() - start, 0.5)

    def test_fake_transport_records_no_authorization_header(self):
        self.connector.call(self.grant, "linear_issues_list", {"team": "BLD"})
        self.connector.call(self.grant, "linear_issue_read", {"identifier": "BLD-1"})

        self.assertGreater(len(self.transport.requests), 0)
        for request in self.transport.requests:
            self.assertNotIn("Authorization", json.dumps(request))
            self.assertNotIn("Bearer", json.dumps(request))
        for hdrs in self.transport.headers_seen:
            self.assertIsNone(hdrs)


class LinearWebhookTests(unittest.TestCase):
    def setUp(self):
        self._prior_wh = os.environ.get(WEBHOOK_SECRET_ENV)
        os.environ[WEBHOOK_SECRET_ENV] = PLANTED_WH
        self.grant = _pilot_grant()

    def tearDown(self):
        if self._prior_wh is None:
            os.environ.pop(WEBHOOK_SECRET_ENV, None)
        else:
            os.environ[WEBHOOK_SECRET_ENV] = self._prior_wh

    def _event_payload(
        self,
        *,
        action="created",
        event_type="AgentSessionEvent",
        org_id="org-tfw-pilot",
        team_id=TEAM_BLD_ID,
        team_key="BLD",
        identifier="BLD-1",
        timestamp_ms=None,
        prompt_context=None,
        comment_body=None,
        activity_body=None,
        activity_signal=None,
        activity_id="act-456",
        creator_id="user-alex",
        actor_user_id="user-alex",
    ):
        ts = int(time.time() * 1000) if timestamp_ms is None else timestamp_ms
        issue = {
            "id": "issue-1",
            "identifier": identifier,
            "teamId": team_id,
            "team": {"id": team_id, "key": team_key},
        }
        session = {"id": "sess-123", "creatorId": creator_id, "issue": issue}
        if comment_body is not None:
            session["comment"] = {"id": "cmt-1", "body": comment_body}
        payload = {
            "type": event_type,
            "action": action,
            "organizationId": org_id,
            "webhookTimestamp": ts,
            "agentSession": session,
        }
        if prompt_context is not None:
            payload["promptContext"] = prompt_context
        if activity_body is not None or activity_signal is not None:
            activity = {"id": activity_id, "userId": actor_user_id}
            if activity_body is not None:
                activity["content"] = {"type": "prompt", "body": activity_body}
            if activity_signal is not None:
                activity["signal"] = activity_signal
            payload["agentActivity"] = activity
        return payload

    def test_webhook_created_drops_prompt_context_uses_comment_and_returns_metadata(self):
        long_comment = (
            "Summarize with user@example.com and "
            "https://uploads.linear.app/org/file/img.png " + ("p" * (MAX_TEXT + 40))
        )
        body, headers = sign_webhook(
            self._event_payload(
                action="created",
                prompt_context='<parent-issue identifier="SEC-1">top secret</parent-issue>',
                comment_body=long_comment,
                creator_id="user-alex",
            ),
            PLANTED_WH,
            delivery_id="deliv-created-1",
        )
        parsed = verify_webhook(body, headers, self.grant)
        self.assertEqual(parsed["type"], "agent_session.created")
        self.assertEqual(parsed["agent_session_id"], "sess-123")
        self.assertEqual(parsed["issue_identifier"], "BLD-1")
        self.assertEqual(parsed["team_id"], TEAM_BLD_ID)
        self.assertEqual(parsed["creator_id"], "user-alex")
        self.assertEqual(parsed["delivery_id"], "deliv-created-1")
        self.assertIsNone(parsed["activity_id"])
        self.assertNotIn("SEC-1", parsed["prompt"])
        self.assertNotIn("top secret", parsed["prompt"])
        self.assertTrue(parsed["prompt"].endswith("\n[truncated]"))
        self.assertNotIn("uploads.linear.app", parsed["prompt"])
        self.assertIsNone(_EMAIL_RE.search(parsed["prompt"]))

        # When no comment exists, promptContext is still never forwarded.
        body2, headers2 = sign_webhook(
            self._event_payload(
                action="created",
                prompt_context='<parent-issue identifier="SEC-1">top secret</parent-issue>',
            ),
            PLANTED_WH,
        )
        parsed2 = verify_webhook(body2, headers2, self.grant)
        self.assertEqual(parsed2["prompt"], "")

    def test_webhook_prompted_case_insensitive_header_and_actor_ids(self):
        body, headers = sign_webhook(
            self._event_payload(
                action="prompted",
                activity_body="Check status on @Vision",
                creator_id="user-alex",
                actor_user_id="user-teammate",
                activity_id="act-789",
            ),
            PLANTED_WH,
            delivery_id="deliv-prompt-1",
        )
        lower_headers = {k.lower(): v for k, v in headers.items()}
        parsed = verify_webhook(body, lower_headers, self.grant)
        self.assertEqual(
            parsed,
            {
                "type": "agent_session.prompted",
                "agent_session_id": "sess-123",
                "issue_identifier": "BLD-1",
                "team_id": TEAM_BLD_ID,
                "creator_id": "user-alex",
                "actor_user_id": "user-teammate",
                "delivery_id": "deliv-prompt-1",
                "activity_id": "act-789",
                "prompt": "Check status on @Vision",
            },
        )

    def test_webhook_stop_signal_and_unknown_signal(self):
        body, headers = sign_webhook(
            self._event_payload(
                action="prompted",
                activity_body="Stop",
                activity_signal="stop",
                activity_id="act-stop-1",
                creator_id="user-alex",
                actor_user_id="user-alex",
            ),
            PLANTED_WH,
            delivery_id="deliv-stop-1",
        )
        parsed = verify_webhook(body, headers, self.grant)
        self.assertEqual(
            parsed,
            {
                "type": "agent_session.stop",
                "agent_session_id": "sess-123",
                "issue_identifier": "BLD-1",
                "team_id": TEAM_BLD_ID,
                "creator_id": "user-alex",
                "actor_user_id": "user-alex",
                "delivery_id": "deliv-stop-1",
                "activity_id": "act-stop-1",
            },
        )

        # R1: stop still delivers when the issue moved to an ungranted team or is absent.
        body_moved, headers_moved = sign_webhook(
            self._event_payload(
                action="prompted",
                team_id=TEAM_SEC_ID,
                team_key="OPS",
                identifier="OPS-9",
                activity_signal="stop",
                activity_id="act-stop-2",
            ),
            PLANTED_WH,
            delivery_id="deliv-stop-2",
        )
        self.assertEqual(
            verify_webhook(body_moved, headers_moved, self.grant),
            {
                "type": "agent_session.stop",
                "agent_session_id": "sess-123",
                "issue_identifier": None,
                "team_id": None,
                "creator_id": "user-alex",
                "actor_user_id": "user-alex",
                "delivery_id": "deliv-stop-2",
                "activity_id": "act-stop-2",
            },
        )

        no_issue_payload = self._event_payload(
            action="prompted",
            activity_signal="stop",
            activity_id="act-stop-3",
        )
        del no_issue_payload["agentSession"]["issue"]
        body_no_issue, headers_no_issue = sign_webhook(
            no_issue_payload, PLANTED_WH, delivery_id="deliv-stop-3"
        )
        self.assertEqual(
            verify_webhook(body_no_issue, headers_no_issue, self.grant),
            {
                "type": "agent_session.stop",
                "agent_session_id": "sess-123",
                "issue_identifier": None,
                "team_id": None,
                "creator_id": "user-alex",
                "actor_user_id": "user-alex",
                "delivery_id": "deliv-stop-3",
                "activity_id": "act-stop-3",
            },
        )

        # Any other non-null signal must be ignored.
        body_other, headers_other = sign_webhook(
            self._event_payload(
                action="prompted",
                activity_body="Continue",
                activity_signal="continue",
            ),
            PLANTED_WH,
        )
        self.assertEqual(verify_webhook(body_other, headers_other, self.grant), {"type": "ignored"})

    def test_webhook_permission_changed_and_oauth_revoked(self):
        ts = int(time.time() * 1000)
        perm_payload = {
            "type": "PermissionChange",
            "action": "teamAccessChanged",
            "organizationId": "org-tfw-pilot",
            "webhookTimestamp": ts,
            "addedTeamIds": [TEAM_SEC_ID],
            "removedTeamIds": [TEAM_BLD_ID],
            "canAccessAllPublicTeams": False,
        }
        body, headers = sign_webhook(perm_payload, PLANTED_WH, delivery_id="deliv-perm-1")
        self.assertEqual(
            verify_webhook(body, headers, self.grant),
            {
                "type": "permission_changed",
                "added_team_ids": [TEAM_SEC_ID],
                "removed_team_ids": [TEAM_BLD_ID],
                "can_access_all_public_teams": False,
                "delivery_id": "deliv-perm-1",
            },
        )

        revoke_payload = {
            "type": "OAuthApp",
            "action": "revoked",
            "organizationId": "org-tfw-pilot",
            "oauthClientId": "oauth-client-1",
            "webhookTimestamp": ts,
        }
        body2, headers2 = sign_webhook(revoke_payload, PLANTED_WH, delivery_id="deliv-revoke-1")
        self.assertEqual(
            verify_webhook(body2, headers2, self.grant),
            {
                "type": "oauth_revoked",
                "oauth_client_id": "oauth-client-1",
                "delivery_id": "deliv-revoke-1",
            },
        )

    def test_webhook_bad_missing_and_non_ascii_signature_raise_denied(self):
        body, headers = sign_webhook(self._event_payload(), PLANTED_WH)

        for bad_sig in ("0" * 64, "é…", ""):
            with self.subTest(sig=bad_sig), self.assertRaises(Denied):
                verify_webhook(body, dict(headers, **{"Linear-Signature": bad_sig}), self.grant)

        with self.assertRaises(Denied):
            verify_webhook(body, {}, self.grant)

        os.environ.pop(WEBHOOK_SECRET_ENV, None)
        with self.assertRaises(Denied):
            verify_webhook(body, headers, self.grant)

    def test_webhook_stale_future_nan_overflow_and_missing_timestamp_raise_denied(self):
        now_ms = int(time.time() * 1000)
        for ts in (now_ms - 65_000, now_ms + 65_000, "not-a-timestamp", True, 10**400):
            with self.subTest(timestamp=ts):
                body, headers = sign_webhook(
                    self._event_payload(timestamp_ms=ts),
                    PLANTED_WH,
                )
                with self.assertRaises(Denied):
                    verify_webhook(body, headers, self.grant)

        # Raw signed JSON with NaN and 1e400 (Infinity).
        for raw_ts in ("NaN", "1e400"):
            raw = (
                f'{{"type":"AgentSessionEvent","action":"created",'
                f'"organizationId":"org-tfw-pilot","webhookTimestamp":{raw_ts}}}'
            ).encode()
            body, headers = sign_raw_webhook(raw, PLANTED_WH)
            with self.subTest(raw_ts=raw_ts), self.assertRaises(Denied):
                verify_webhook(body, headers, self.grant)

        payload = self._event_payload()
        del payload["webhookTimestamp"]
        body, headers = sign_webhook(payload, PLANTED_WH)
        with self.assertRaises(Denied):
            verify_webhook(body, headers, self.grant)

    def test_webhook_wrong_organization_raises_denied(self):
        body, headers = sign_webhook(
            self._event_payload(org_id="org-wrong"),
            PLANTED_WH,
        )
        with self.assertRaises(Denied):
            verify_webhook(body, headers, self.grant)

    def test_webhook_ignores_ungranted_team_team_key_mismatch_and_other_events(self):
        # Ungranted team id, even if key claims to be BLD (renamed-team attack).
        body, headers = sign_webhook(
            self._event_payload(
                team_id=TEAM_SEC_ID,
                team_key="BLD",
                identifier="BLD-1",
                comment_body="ungranted body",
            ),
            PLANTED_WH,
        )
        self.assertEqual(verify_webhook(body, headers, self.grant), {"type": "ignored"})

        # Granted team id, but issue.team.key disagrees with issue.identifier prefix.
        body_mm, headers_mm = sign_webhook(
            self._event_payload(
                team_id=TEAM_BLD_ID,
                team_key="SEC",
                identifier="BLD-1",
                comment_body="mismatch",
            ),
            PLANTED_WH,
        )
        self.assertEqual(verify_webhook(body_mm, headers_mm, self.grant), {"type": "ignored"})

        # Unrelated event type.
        body_other, headers_other = sign_webhook(
            self._event_payload(event_type="Issue", action="update"),
            PLANTED_WH,
        )
        self.assertEqual(verify_webhook(body_other, headers_other, self.grant), {"type": "ignored"})

    def test_webhook_malformed_or_deeply_nested_body_raises_invalid(self):
        body, headers = sign_raw_webhook(b"{not-json", PLANTED_WH)
        with self.assertRaises(Invalid):
            verify_webhook(body, headers, self.grant)

        deep = (b"[" * 2000) + (b"]" * 2000)
        body_deep, headers_deep = sign_raw_webhook(deep, PLANTED_WH)
        with self.assertRaises(Invalid):
            verify_webhook(body_deep, headers_deep, self.grant)

        with self.assertRaises(Invalid):
            verify_webhook("not-bytes", {}, self.grant)


if __name__ == "__main__":
    unittest.main()
