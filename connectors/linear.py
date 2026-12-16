"""Read-only Linear GraphQL connector for the company gateway broker.

Verified · Linear docs, checked 14 Dec 2026:
- GraphQL endpoint: https://api.linear.app/graphql
  (https://linear.app/developers/graphql)
- OAuth app actor (`actor=app`) uses `Authorization: Bearer <token>`
  (https://linear.app/developers/oauth-2-0-authentication,
   https://linear.app/developers/oauth-actor-authorization)
- Personal API keys are sent as `Authorization: <key>` with no `Bearer` prefix
  (checked 15 Dec 2026, https://linear.app/developers/graphql)
- Webhooks use `Linear-Signature` (HMAC-SHA256 hex digest of raw body bytes),
  `Linear-Delivery` delivery id header, and `webhookTimestamp` (UNIX ms,
  recommended 60 s freshness window)
  (https://linear.app/developers/webhooks,
   https://linear.app/developers/agent-interaction,
   https://linear.app/developers/agent-signals)

Inferred · Linear builder, 14 Dec 2026:
- First slice is strictly read-only. No mutation operations are registered.
- Grant.resources holds immutable Linear team UUIDs. Every GraphQL query
  checks organization.id and resolves team.id against the grant in the same
  response (no cached workspace check).
- All outputs are narrowly projected, bounded, and scrubbed of emails and
  attachment URLs.
"""

import json
import math
import re
import time
import urllib.parse

from .base import (
    Connector,
    Denied,
    Grant,
    HttpTransport,
    Invalid,
    Operation,
    Unavailable,
    clip,
    verify_hmac_sha256,
)

BASE_URL = "https://api.linear.app"
SECRET_ENV = "TFW_LINEAR_TOKEN"
WEBHOOK_SECRET_ENV = "TFW_LINEAR_WEBHOOK_SECRET"
WEBHOOK_MAX_AGE_MS = 60_000
MAX_COMMENTS = 20
MAX_LABELS = 50
MAX_SHORT_TEXT = 200
MAX_ID_LEN = 128
MAX_TEAM_IDS = 500
MAX_URL_LEN = 2048

TEAM_KEY_PATTERN = r"^[A-Z]{2,6}$"
ISSUE_ID_PATTERN = r"^[A-Z]{2,6}-[0-9]{1,6}$"
_ISSUE_ID_RE = re.compile(ISSUE_ID_PATTERN)
_ISO_TIMESTAMP_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$"
)
_CLOSED_STATE_TYPES = ["completed", "canceled"]

# Bounded regexes prevent quadratic backtracking on hostile text.
_ATTACHMENT_URL_RE = re.compile(
    r"(?:https?(?::|%3a)(?://|%2f%2f)|//|%2f%2f)?"
    r"uploads(?:\.|%2e)linear(?:\.|%2e)app"
    r"(?:[^\s)\]>\"']{0,2048})",
    re.IGNORECASE,
)
_EMAIL_RE = re.compile(
    r"[A-Za-z0-9._%+-]{1,64}(?:@|%40|%2540|\uff20)[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24}(?![A-Za-z])",
    re.IGNORECASE,
)

_ISSUES_LIST_QUERY = """
query ListIssues($teamKey: String!, $teamIds: [ID!]!, $filter: IssueFilter!, $limit: Int!) {
  organization {
    id
  }
  teams(filter: { key: { eq: $teamKey }, id: { in: $teamIds } }, first: 1) {
    nodes {
      id
      key
    }
  }
  issues(filter: $filter, first: $limit, orderBy: updatedAt) {
    nodes {
      identifier
      title
      priority
      updatedAt
      url
      team {
        id
        key
      }
      state {
        name
        type
      }
      assignee {
        displayName
      }
    }
  }
}
""".strip()

# Linear schema documents comments(first: 20, orderBy: createdAt) as newest first;
# the connector reverses the page locally to return chronological order.
# Exact live ordering remains unconfirmed until the first live trial.
_ISSUE_READ_QUERY = """
query ReadIssue($teamKey: String!, $teamIds: [ID!]!, $number: Float!) {
  organization {
    id
  }
  issues(
    filter: {
      team: { key: { eq: $teamKey }, id: { in: $teamIds } }
      number: { eq: $number }
    }
    first: 1
  ) {
    nodes {
      identifier
      title
      description
      url
      team {
        id
        key
      }
      state {
        name
      }
      labels {
        nodes {
          name
        }
      }
      assignee {
        displayName
      }
      comments(first: 20, orderBy: createdAt) {
        nodes {
          createdAt
          body
          user {
            displayName
          }
        }
      }
    }
  }
}
""".strip()

OPERATIONS = {
    "linear_issues_list": Operation(
        name="linear_issues_list",
        description="List one page of Linear issues in a granted team.",
        input_schema={
            "type": "object",
            "required": ["team"],
            "properties": {
                "team": {"type": "string", "pattern": TEAM_KEY_PATTERN},
                "state": {"type": "string", "enum": ["open", "all"]},
                "limit": {"type": "integer", "minimum": 1, "maximum": 50},
            },
        },
        effect=False,
    ),
    "linear_issue_read": Operation(
        name="linear_issue_read",
        description="Read one Linear issue and its newest 20 comments in a granted team.",
        input_schema={
            "type": "object",
            "required": ["identifier"],
            "properties": {
                "identifier": {"type": "string", "pattern": ISSUE_ID_PATTERN},
            },
        },
        effect=False,
    ),
}


def _sanitize_text(text):
    if not isinstance(text, str):
        return ""
    cleaned = _ATTACHMENT_URL_RE.sub("[attachment removed]", text)
    return _EMAIL_RE.sub("[redacted]", cleaned)


def _clean_short_text(value):
    if not isinstance(value, str):
        return None
    cleaned = _sanitize_text(value.strip())
    if not cleaned:
        return None
    return cleaned[:MAX_SHORT_TEXT]


def _clean_name(value):
    if not isinstance(value, str):
        return None
    stripped = value.strip()
    if not stripped or _EMAIL_RE.fullmatch(stripped):
        return None
    return _sanitize_text(stripped)[:MAX_SHORT_TEXT]


def _clean_id(value):
    if not isinstance(value, str):
        return None
    stripped = value.strip()
    if (
        not stripped
        or len(stripped) > MAX_ID_LEN
        or any(ch.isspace() or ord(ch) < 32 for ch in stripped)
        or _EMAIL_RE.search(stripped)
        or _ATTACHMENT_URL_RE.search(stripped)
    ):
        return None
    return stripped


def _clean_timestamp(value):
    if not isinstance(value, str):
        return None
    return value if _ISO_TIMESTAMP_RE.fullmatch(value) else None


def _safe_issue_url(value):
    if not isinstance(value, str):
        return ""
    stripped = value.strip()
    if (
        not stripped
        or len(stripped) > MAX_URL_LEN
        or _EMAIL_RE.search(stripped)
        or _ATTACHMENT_URL_RE.search(stripped)
    ):
        return ""
    try:
        parsed = urllib.parse.urlsplit(stripped)
    except ValueError:
        return ""
    if parsed.scheme != "https" or parsed.hostname != "linear.app":
        return ""
    return stripped


def _nested_str(obj, *keys):
    current = obj
    for key in keys:
        if not isinstance(current, dict):
            return None
        current = current.get(key)
    return current if isinstance(current, str) else None


def _get_header(headers, name):
    target = name.lower()
    for key, value in headers.items():
        if isinstance(key, str) and key.lower() == target:
            return value
    return None


def _clean_id_list(values):
    if not isinstance(values, list):
        return []
    result = []
    for item in values[:MAX_TEAM_IDS]:
        cleaned = _clean_id(item)
        if cleaned is not None:
            result.append(cleaned)
    return result


def _is_fresh_timestamp(timestamp, now_ms):
    if isinstance(timestamp, bool) or not isinstance(timestamp, (int, float)):
        return False
    try:
        return math.isfinite(timestamp) and abs(now_ms - timestamp) <= WEBHOOK_MAX_AGE_MS
    except OverflowError:
        return False


def verify_webhook(body: bytes, headers: dict, grant: Grant, *, now: float | None = None) -> dict:
    """Verify a Linear webhook and parse agent-session, permission or revocation events.

    Raises Invalid on malformed input/JSON, Denied on bad signature, stale/non-finite
    timestamp, wrong provider or wrong organization. Returns {"type": "ignored"} for
    other event types, unknown signals, or agent-session events outside grant.resources.
    """
    if not isinstance(body, bytes) or not isinstance(headers, dict):
        raise Invalid()
    if not isinstance(grant, Grant) or grant.provider != "linear" or not grant.workspace:
        raise Denied()

    signature = _get_header(headers, "Linear-Signature")
    if not isinstance(signature, str) or not signature.strip():
        raise Denied()
    if not verify_hmac_sha256(WEBHOOK_SECRET_ENV, body, signature, encoding="hex"):
        raise Denied()

    try:
        payload = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise Invalid() from None
    if not isinstance(payload, dict):
        raise Invalid()

    now_ms = (time.time() if now is None else now) * 1000
    if not _is_fresh_timestamp(payload.get("webhookTimestamp"), now_ms):
        raise Denied()

    org_id = payload.get("organizationId")
    if not isinstance(org_id, str) or not org_id or org_id != grant.workspace:
        raise Denied()

    delivery_id = _clean_id(_get_header(headers, "Linear-Delivery"))
    event_type = payload.get("type")
    action = payload.get("action")

    if event_type == "PermissionChange" and action == "teamAccessChanged":
        return _parse_permission_changed(payload, delivery_id)
    if event_type == "OAuthApp" and action == "revoked":
        return {
            "type": "oauth_revoked",
            "oauth_client_id": _clean_id(payload.get("oauthClientId")),
            "delivery_id": delivery_id,
        }
    if event_type != "AgentSessionEvent" or action not in ("created", "prompted"):
        return {"type": "ignored"}

    return _parse_agent_session_event(payload, action, grant, delivery_id)


def _parse_permission_changed(payload, delivery_id):
    source = payload
    if (
        "addedTeamIds" not in payload
        and "removedTeamIds" not in payload
        and "canAccessAllPublicTeams" not in payload
    ):
        nested = payload.get("data")
        if isinstance(nested, dict):
            source = nested
    raw_public = source.get("canAccessAllPublicTeams")
    can_access_all_public_teams = raw_public if isinstance(raw_public, bool) else None
    return {
        "type": "permission_changed",
        "added_team_ids": _clean_id_list(source.get("addedTeamIds")),
        "removed_team_ids": _clean_id_list(source.get("removedTeamIds")),
        "can_access_all_public_teams": can_access_all_public_teams,
        "delivery_id": delivery_id,
    }


def _parse_agent_session_event(payload, action, grant, delivery_id):
    session = payload.get("agentSession")
    if not isinstance(session, dict):
        return {"type": "ignored"}
    session_id = _clean_id(session.get("id"))
    if not session_id:
        return {"type": "ignored"}

    creator_id = _clean_id(session.get("creatorId") or _nested_str(session, "creator", "id"))
    activity = payload.get("agentActivity")
    activity_dict = activity if isinstance(activity, dict) else None
    activity_id = _clean_id(activity_dict.get("id")) if activity_dict else None
    issue = session.get("issue")

    if action == "prompted":
        actor_user_id = (
            _clean_id(activity_dict.get("userId") or _nested_str(activity_dict, "user", "id"))
            if activity_dict
            else None
        )
        signal = activity_dict.get("signal") if activity_dict else None
        if signal is not None:
            if signal == "stop":
                granted_id, granted_team_id = _granted_issue_ref(issue, grant)
                return {
                    "type": "agent_session.stop",
                    "agent_session_id": session_id,
                    "issue_identifier": granted_id,
                    "team_id": granted_team_id,
                    "creator_id": creator_id,
                    "actor_user_id": actor_user_id,
                    "delivery_id": delivery_id,
                    "activity_id": activity_id,
                }
            return {"type": "ignored"}

    identifier, team_id = _granted_issue_ref(issue, grant)
    if not identifier or not team_id:
        return {"type": "ignored"}

    if action == "prompted":
        prompt = _extract_activity_body(activity_dict)
        return {
            "type": "agent_session.prompted",
            "agent_session_id": session_id,
            "issue_identifier": identifier,
            "team_id": team_id,
            "creator_id": creator_id,
            "actor_user_id": actor_user_id,
            "delivery_id": delivery_id,
            "activity_id": activity_id,
            "prompt": clip(_sanitize_text(prompt)),
        }

    # Never forward promptContext; it can contain cross-team parent issues or projects.
    comment_body = _nested_str(session, "comment", "body") or ""
    return {
        "type": "agent_session.created",
        "agent_session_id": session_id,
        "issue_identifier": identifier,
        "team_id": team_id,
        "creator_id": creator_id,
        "delivery_id": delivery_id,
        "activity_id": activity_id,
        "prompt": clip(_sanitize_text(comment_body)),
    }


def _granted_issue_ref(issue, grant):
    if not isinstance(issue, dict):
        return None, None
    identifier = issue.get("identifier")
    if not isinstance(identifier, str) or not _ISSUE_ID_RE.fullmatch(identifier):
        return None, None
    team_id = _resolve_webhook_team_id(issue, identifier)
    if not team_id or team_id not in grant.resources:
        return None, None
    return identifier, team_id


def _resolve_webhook_team_id(issue, identifier):
    prefix = identifier.split("-", 1)[0]
    team_obj = issue.get("team")
    if isinstance(team_obj, dict) and "key" in team_obj:
        team_key = team_obj.get("key")
        if not isinstance(team_key, str) or team_key != prefix:
            return None

    direct_id = _clean_id(issue.get("teamId"))
    nested_id = _clean_id(_nested_str(issue, "team", "id"))
    if direct_id and nested_id and direct_id != nested_id:
        return None
    return direct_id or nested_id


def _extract_activity_body(activity):
    if not isinstance(activity, dict):
        return ""
    content_body = _nested_str(activity, "content", "body")
    if content_body:
        return content_body
    direct_body = activity.get("body")
    return direct_body if isinstance(direct_body, str) else ""


class LinearConnector(Connector):
    """Broker-side read-only connector for Linear's GraphQL API."""

    provider = "linear"
    verify_webhook = staticmethod(verify_webhook)

    def __init__(self, transport):
        super().__init__(transport)

    @classmethod
    def live(cls, *, timeout=20, credential=None, scheme="Bearer"):
        """Construct a live connector bound to api.linear.app and TFW_LINEAR_TOKEN.

        Defaults to `scheme="Bearer"` for OAuth 2.0 tokens. Pass `scheme=""` for
        Linear personal API keys (`Authorization: <key>`, no `Bearer` prefix;
        verified against https://linear.app/developers/graphql on 15 Dec 2026).
        """
        if scheme not in ("Bearer", ""):
            raise ValueError("Linear auth scheme must be 'Bearer' or ''")
        return cls(
            HttpTransport(
                BASE_URL,
                SECRET_ENV,
                scheme=scheme,
                timeout=timeout,
                credential=credential,
            )
        )

    def operations(self):
        return dict(OPERATIONS)

    def run(self, grant, operation, arguments):
        if not grant.workspace or not grant.resources:
            raise Denied()
        if operation.name == "linear_issues_list":
            return self._issues_list(grant, arguments)
        if operation.name == "linear_issue_read":
            return self._issue_read(grant, arguments)
        raise Denied()

    def _graphql(self, grant, query, variables):
        status, payload = self.transport.send(
            "POST",
            "/graphql",
            body={"query": query, "variables": variables},
        )
        if status != 200 or not isinstance(payload, dict):
            raise Unavailable()
        if payload.get("errors"):
            raise Unavailable()
        data = payload.get("data")
        if not isinstance(data, dict):
            raise Unavailable()
        org_id = _nested_str(data, "organization", "id")
        if not org_id:
            raise Unavailable()
        if org_id != grant.workspace:
            raise Denied()
        return data

    def _issues_list(self, grant, arguments):
        team = arguments["team"]
        state = arguments.get("state", "open")
        limit = arguments.get("limit", 20)
        team_ids = sorted(grant.resources)

        issue_filter = {"team": {"key": {"eq": team}, "id": {"in": team_ids}}}
        if state == "open":
            issue_filter["state"] = {"type": {"nin": list(_CLOSED_STATE_TYPES)}}

        data = self._graphql(
            grant,
            _ISSUES_LIST_QUERY,
            {"teamKey": team, "teamIds": team_ids, "filter": issue_filter, "limit": limit},
        )

        teams_conn = data.get("teams")
        team_nodes = teams_conn.get("nodes") if isinstance(teams_conn, dict) else None
        if not isinstance(team_nodes, list):
            raise Unavailable()
        if not team_nodes:
            raise Denied()
        team_node = team_nodes[0]
        if not isinstance(team_node, dict):
            raise Unavailable()
        resolved_team_id = _clean_id(team_node.get("id"))
        if (
            not resolved_team_id
            or resolved_team_id not in grant.resources
            or team_node.get("key") != team
        ):
            raise Denied()

        issues_conn = data.get("issues")
        nodes = issues_conn.get("nodes") if isinstance(issues_conn, dict) else None
        if not isinstance(nodes, list):
            raise Unavailable()

        projected = []
        for node in nodes[:limit]:
            if not isinstance(node, dict):
                raise Unavailable()
            node_team_id = _clean_id(_nested_str(node, "team", "id"))
            node_team_key = _nested_str(node, "team", "key")
            if (
                node_team_id != resolved_team_id
                or node_team_id not in grant.resources
                or node_team_key != team
            ):
                raise Denied()
            identifier = node.get("identifier")
            if (
                not isinstance(identifier, str)
                or not _ISSUE_ID_RE.fullmatch(identifier)
                or identifier.split("-", 1)[0] != team
            ):
                raise Unavailable()
            priority = node.get("priority")
            projected_priority = priority if type(priority) is int else None
            projected.append(
                {
                    "identifier": identifier,
                    "title": clip(_sanitize_text(node.get("title") or "")),
                    "state": _clean_short_text(_nested_str(node, "state", "name")),
                    "priority": projected_priority,
                    "assignee": _clean_name(_nested_str(node, "assignee", "displayName")),
                    "updatedAt": _clean_timestamp(node.get("updatedAt")),
                    "url": _safe_issue_url(node.get("url")),
                }
            )
        return {"team": team, "state": state, "issues": projected}

    def _issue_read(self, grant, arguments):
        identifier = arguments["identifier"]
        team_key, number_str = identifier.split("-", 1)
        team_ids = sorted(grant.resources)

        data = self._graphql(
            grant,
            _ISSUE_READ_QUERY,
            {"teamKey": team_key, "teamIds": team_ids, "number": int(number_str)},
        )
        issues_conn = data.get("issues")
        nodes = issues_conn.get("nodes") if isinstance(issues_conn, dict) else None
        if not isinstance(nodes, list):
            raise Unavailable()
        if not nodes:
            raise Denied()

        issue = nodes[0]
        if not isinstance(issue, dict):
            raise Unavailable()
        issue_team_id = _clean_id(_nested_str(issue, "team", "id"))
        issue_team_key = _nested_str(issue, "team", "key")
        if not issue_team_id or issue_team_id not in grant.resources or issue_team_key != team_key:
            raise Denied()

        returned_id = issue.get("identifier")
        if (
            not isinstance(returned_id, str)
            or not _ISSUE_ID_RE.fullmatch(returned_id)
            or returned_id != identifier
        ):
            raise Unavailable()

        labels_conn = issue.get("labels")
        label_nodes = labels_conn.get("nodes") if isinstance(labels_conn, dict) else []
        labels = []
        if isinstance(label_nodes, list):
            for label in label_nodes[:MAX_LABELS]:
                if isinstance(label, dict):
                    cleaned_label = _clean_short_text(label.get("name"))
                    if cleaned_label is not None:
                        labels.append(cleaned_label)

        comments_conn = issue.get("comments")
        comment_nodes = comments_conn.get("nodes") if isinstance(comments_conn, dict) else []
        comments = []
        if isinstance(comment_nodes, list):
            # Reverse newest-first Relay page locally into chronological order.
            for comment in reversed(comment_nodes[:MAX_COMMENTS]):
                if not isinstance(comment, dict):
                    continue
                comments.append(
                    {
                        "author": _clean_name(_nested_str(comment, "user", "displayName")),
                        "createdAt": _clean_timestamp(comment.get("createdAt")),
                        "body": clip(_sanitize_text(comment.get("body") or "")),
                    }
                )

        return {
            "identifier": returned_id,
            "title": clip(_sanitize_text(issue.get("title") or "")),
            "description": clip(_sanitize_text(issue.get("description") or "")),
            "state": _clean_short_text(_nested_str(issue, "state", "name")),
            "labels": labels,
            "assignee": _clean_name(_nested_str(issue, "assignee", "displayName")),
            "url": _safe_issue_url(issue.get("url")),
            "comments": comments,
        }


live = LinearConnector.live
