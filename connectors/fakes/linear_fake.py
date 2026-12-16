"""In-process fake of Linear's GraphQL API and webhook signer for tests.

Inferred · Linear builder, 14 Dec 2026. Matches the GraphQL queries, team UUID
filters, Relay comment ordering (first=newest first, last=oldest first), and
webhook shapes verified against Linear's public docs and schema on 14 Dec 2026.
Never touches the network or real credentials.
"""

import hashlib
import hmac
import json
import re

from ..base import MAX_TEXT

TEAM_BLD_ID = "11111111-1111-4111-8111-111111111111"
TEAM_SEC_ID = "22222222-2222-4222-8222-222222222222"

_OP_NAME_RE = re.compile(r"\b(?:query|mutation)\s+([A-Za-z_][A-Za-z0-9_]*)")
_COMMENTS_ARG_RE = re.compile(r"comments\s*\(\s*(first|last)\s*:\s*(\d+)")


def default_teams():
    return [
        {"id": TEAM_BLD_ID, "key": "BLD", "name": "Build"},
        {"id": TEAM_SEC_ID, "key": "SEC", "name": "Security"},
    ]


def default_issues():
    """Return synthetic issues covering open/closed, comments, clipping and hygiene."""
    many_comments = [
        {
            "createdAt": f"2026-12-14T00:{i:02d}:00.000Z",
            "body": (
                f"Comment #{i} with member@example.com, alt%40example.com, "
                f"wide\uff20example.com and //uploads.linear.app/org/f/{i}.png"
            ),
            "user": {
                "displayName": "Alex" if i % 2 == 0 else "alex@example.com",
                "email": "alex@example.com",
            },
        }
        for i in range(1, 26)
    ]
    many_comments[-1]["body"] = "Latest comment: " + ("x" * (MAX_TEXT + 100))

    return [
        {
            "id": "issue-bld-1",
            "identifier": "BLD-1",
            "number": 1,
            "title": "Prove one private Vision answer across Linear, Notion and Granola",
            "description": (
                "Summary with inline email owner@example.com, encoded "
                "https%3A%2F%2Fuploads.linear.app%2Forg-tfw%2Fatt-2%2Fdoc.pdf and attachment "
                "![shot](https://uploads.linear.app/org-tfw/att-1/screenshot.png). "
                + ("d" * (MAX_TEXT + 50))
            ),
            "priority": 2,
            "updatedAt": "2026-12-14T06:00:00.000Z",
            "url": "https://linear.app/terraform-works/issue/BLD-1/prove-vision-answer",
            "team": {"id": TEAM_BLD_ID, "key": "BLD", "name": "Build"},
            "state": {"name": "In Progress", "type": "started"},
            "labels": {"nodes": [{"name": "pilot"}, {"name": "gateway"}]},
            "assignee": {"displayName": "Alex", "email": "alex@example.com"},
            "attachments": [
                {
                    "id": "att-1",
                    "url": "https://uploads.linear.app/org-tfw/att-1/screenshot.png",
                }
            ],
            "comments": {"nodes": many_comments},
        },
        {
            "id": "issue-bld-2",
            "identifier": "BLD-2",
            "number": 2,
            "title": "Restore the shared repository checkout",
            "description": "Unassigned todo issue.",
            "priority": 1,
            "updatedAt": "2026-12-14T05:00:00.000Z",
            "url": "https://linear.app/terraform-works/issue/BLD-2/restore-checkout",
            "team": {"id": TEAM_BLD_ID, "key": "BLD", "name": "Build"},
            "state": {"name": "Todo", "type": "unstarted"},
            "labels": {"nodes": [{"name": "infra"}]},
            "assignee": None,
            "attachments": [],
            "comments": {"nodes": []},
        },
        {
            "id": "issue-bld-3",
            "identifier": "BLD-3",
            "number": 3,
            "title": "Completed baseline trial",
            "description": "Finished work.",
            "priority": 3,
            "updatedAt": "2026-12-13T10:00:00.000Z",
            "url": "https://linear.app/terraform-works/issue/BLD-3/completed-trial",
            "team": {"id": TEAM_BLD_ID, "key": "BLD", "name": "Build"},
            "state": {"name": "Done", "type": "completed"},
            "labels": {"nodes": []},
            "assignee": {"displayName": "Alex", "email": "alex@example.com"},
            "attachments": [],
            "comments": {"nodes": []},
        },
        {
            "id": "issue-bld-4",
            "identifier": "BLD-4",
            "number": 4,
            "title": "Canceled draft",
            "description": "No longer needed.",
            "priority": 4,
            "updatedAt": "2026-12-12T10:00:00.000Z",
            "url": "https://linear.app/terraform-works/issue/BLD-4/canceled-draft",
            "team": {"id": TEAM_BLD_ID, "key": "BLD", "name": "Build"},
            "state": {"name": "Canceled", "type": "canceled"},
            "labels": {"nodes": []},
            "assignee": None,
            "attachments": [],
            "comments": {"nodes": []},
        },
        {
            "id": "issue-sec-1",
            "identifier": "SEC-1",
            "number": 1,
            "title": "Restricted security audit",
            "description": "Must never be returned to BLD-only grants.",
            "priority": 1,
            "updatedAt": "2026-12-14T06:30:00.000Z",
            "url": "https://linear.app/terraform-works/issue/SEC-1/security-audit",
            "team": {"id": TEAM_SEC_ID, "key": "SEC", "name": "Security"},
            "state": {"name": "In Progress", "type": "started"},
            "labels": {"nodes": [{"name": "restricted"}]},
            "assignee": {"displayName": "Sec Lead", "email": "sec@example.com"},
            "attachments": [],
            "comments": {"nodes": []},
        },
    ]


class LinearFake:
    """In-process fake GraphQL endpoint compatible with connectors.base.FakeTransport."""

    def __init__(self, *, organization_id="org-tfw-pilot", teams=None, issues=None, scripted=None):
        self.organization_id = organization_id
        self.teams = list(default_teams() if teams is None else teams)
        self.issues = list(default_issues() if issues is None else issues)
        self.scripted = list(scripted or [])
        self.operations = []
        self.queries = []

    def queue_response(self, status, payload):
        """Force the next request to return (status, payload)."""
        self.scripted.append((status, payload))

    def __call__(self, method, path, query, body):
        if method != "POST" or path != "/graphql":
            return 404, {"errors": [{"message": "Not found"}]}
        if not isinstance(body, dict) or not isinstance(body.get("query"), str):
            return 400, {"errors": [{"message": "Missing GraphQL query"}]}

        gql = body["query"]
        variables = body.get("variables") or {}
        match = _OP_NAME_RE.search(gql)
        op_name = match.group(1) if match else "unknown"
        self.operations.append(op_name)
        self.queries.append((op_name, gql, variables))

        if self.scripted:
            return self.scripted.pop(0)

        if op_name == "ListIssues":
            return self._handle_list(variables)
        if op_name == "ReadIssue":
            return self._handle_read(gql, variables)
        return 400, {"errors": [{"message": f"Unsupported operation: {op_name}"}]}

    def _handle_list(self, variables):
        team_key = variables.get("teamKey")
        allowed_ids = set(variables.get("teamIds") or [])
        issue_filter = variables.get("filter") or {}
        limit = variables.get("limit", 20)
        filter_team = issue_filter.get("team") or {}
        filter_key = (filter_team.get("key") or {}).get("eq")
        filter_ids = set((filter_team.get("id") or {}).get("in") or [])
        excluded_types = set(((issue_filter.get("state") or {}).get("type") or {}).get("nin") or [])

        matched_teams = [
            team for team in self.teams if team["key"] == team_key and team["id"] in allowed_ids
        ][:1]

        matched_issues = [
            issue
            for issue in self.issues
            if issue["team"]["key"] == filter_key
            and issue["team"]["id"] in filter_ids
            and issue["state"]["type"] not in excluded_types
        ]
        matched_issues.sort(key=lambda item: item["updatedAt"], reverse=True)
        return 200, {
            "data": {
                "organization": {"id": self.organization_id},
                "teams": {"nodes": matched_teams},
                "issues": {"nodes": matched_issues[:limit]},
            }
        }

    def _handle_read(self, gql, variables):
        team_key = variables.get("teamKey")
        allowed_ids = set(variables.get("teamIds") or [])
        number = variables.get("number")

        arg_match = _COMMENTS_ARG_RE.search(gql)
        direction = arg_match.group(1) if arg_match else "first"
        count = int(arg_match.group(2)) if arg_match else 20

        for issue in self.issues:
            if (
                issue["team"]["key"] == team_key
                and issue["team"]["id"] in allowed_ids
                and issue["number"] == number
            ):
                copy = dict(issue)
                comments = list(issue.get("comments", {}).get("nodes", []))
                # Linear schema: newest first with `first`, oldest first with `last`.
                comments.sort(key=lambda c: c["createdAt"], reverse=(direction == "first"))
                copy["comments"] = {"nodes": comments[:count]}
                return 200, {
                    "data": {
                        "organization": {"id": self.organization_id},
                        "issues": {"nodes": [copy]},
                    }
                }
        return 200, {
            "data": {
                "organization": {"id": self.organization_id},
                "issues": {"nodes": []},
            }
        }


def sign_webhook(payload, planted_key, *, delivery_id="deliv-1"):
    """Build raw JSON bytes and Linear webhook headers using a test value."""
    body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    return sign_raw_webhook(
        body,
        planted_key,
        event_type=str(payload.get("type", "")),
        delivery_id=delivery_id,
    )


def sign_raw_webhook(body, planted_key, *, event_type="AgentSessionEvent", delivery_id="deliv-1"):
    """Sign arbitrary raw bytes for malformed-JSON or NaN webhook tests."""
    signature = hmac.new(planted_key.encode("utf-8"), body, hashlib.sha256).hexdigest()
    headers = {
        "Linear-Signature": signature,
        "Linear-Event": event_type,
        "Content-Type": "application/json",
    }
    if delivery_id is not None:
        headers["Linear-Delivery"] = delivery_id
    return body, headers
