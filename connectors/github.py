"""Read-only GitHub REST API v3 connector for the company gateway broker.

Verified · GitHub REST API docs, checked 15 Dec 2026:
- Base URL: https://api.github.com
- Fine-grained personal access tokens use `Authorization: Bearer <token>`,
  `X-GitHub-Api-Version: 2022-11-28`, and a `User-Agent` header
  (https://docs.github.com/en/rest/authentication/authenticating-to-the-rest-api,
   https://docs.github.com/en/rest/about-the-rest-api/api-versions).
- Endpoints used (read-only):
  - GET /user/repos
  - GET /repos/{owner}/{repo}
  - GET /repos/{owner}/{repo}/contents/{path}
  - GET /repos/{owner}/{repo}/pulls
  - GET /repos/{owner}/{repo}/pulls/{pull_number}
  - GET /repos/{owner}/{repo}/pulls/{pull_number}/files
  - GET /repos/{owner}/{repo}/pulls/{pull_number}/reviews
  - GET /repos/{owner}/{repo}/issues
  - GET /repos/{owner}/{repo}/issues/{issue_number}
  - GET /repos/{owner}/{repo}/issues/{issue_number}/comments
  - GET /repos/{owner}/{repo}/commits
  - GET /repos/{owner}/{repo}/commits/{ref}/check-runs
  - GET /repos/{owner}/{repo}/commits/{ref}/status
- Rate limits return HTTP 429 or HTTP 403 with a rate-limit error message
  (https://docs.github.com/en/rest/using-the-rest-api/rate-limits-for-the-rest-api).

Inferred · Gateway builder L1, 15 Dec 2026:
- Runs only inside the broker process. Never holds, prints or logs credentials.
- Strictly read-only (`effect=False` on all 10 operations).
- `Grant.workspace` is the allowed GitHub owner (org or user); `Grant.resources`
  holds allowed `owner/repo` names. Anything outside the grant and any missing
  resource (HTTP 404) raise an identical bare `Denied()`.
- All outputs are narrow projections, clipped via `clip()`, and scrubbed of
  emails, avatar URLs and download URLs.
"""

import base64
import binascii
import re
import unicodedata
import urllib.parse

from .base import (
    MAX_TEXT,
    Connector,
    Denied,
    HttpTransport,
    Invalid,
    Operation,
    Unavailable,
    check_arguments,
    clip,
)

BASE_URL = "https://api.github.com"
SECRET_ENV = "TFW_GITHUB_TOKEN"
API_VERSION = "2022-11-28"
USER_AGENT = "tfw-gateway"
DEFAULT_TIMEOUT = 20
RATE_LIMITED_MESSAGE = "GitHub rate limited"

DEFAULT_HEADERS = {
    "X-GitHub-Api-Version": API_VERSION,
    "User-Agent": USER_AGENT,
}

DEFAULT_LIMIT = 20
DEFAULT_REPOS_LIMIT = 30
MAX_LIMIT = 100
MAX_PER_PAGE = 100
MAX_REPO_PAGES = 5
MAX_ISSUE_PAGES = 3
MAX_DIFF_PAGES = 3
MAX_COMMENT_PAGE = 1000
MAX_COMMENTS = 20
MAX_CHANGED_FILES = 100
MAX_LABELS = 50
MAX_ASSIGNEES = 20
MAX_TOPICS = 20
MAX_CHECKS = 100
MAX_STATUSES = 100
MAX_SHORT_TEXT = 200
MAX_PATH_LEN = 500
MAX_REF_LEN = 200
MAX_URL_LEN = 2048
MAX_FILE_BYTES = 1_048_576
MAX_NUMBER = 1_000_000_000

OWNER_PATTERN = r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$"
REPO_NAME_PATTERN = r"^[A-Za-z0-9._-]{1,100}$"
REPO_ARG_PATTERN = r"^(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?/)?[A-Za-z0-9._-]{1,100}$"

_OWNER_RE = re.compile(OWNER_PATTERN)
_REPO_NAME_RE = re.compile(REPO_NAME_PATTERN)
_LOGIN_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?(?:\[bot\])?$")
_SHA_RE = re.compile(r"^[0-9a-fA-F]{40}$")
_ISO_TIMESTAMP_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$"
)

# Bounded linear-time regexes prevent quadratic backtracking on hostile text.
_EMAIL_RE = re.compile(
    r"[A-Za-z0-9._%+-]{1,64}(?:@|%40|%2540|\uff20)[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24}(?![A-Za-z])",
    re.IGNORECASE,
)
_GITHUB_ASSET_URL_RE = re.compile(
    r"(?:https?(?::|%3a)(?://|%2f%2f)|//|%2f%2f)?"
    r"(?:avatars[0-9]{0,2}|raw|objects|codeload|user-images|private-user-images)"
    r"(?:\.|%2e)githubusercontent(?:\.|%2e)com"
    r"(?:[^\s)\]>\"']{0,2048})",
    re.IGNORECASE,
)
_GITHUB_DOWNLOAD_URL_RE = re.compile(
    r"(?:https?(?::|%3a)(?://|%2f%2f)|//|%2f%2f)"
    r"(?:www(?:\.|%2e))?github(?:\.|%2e)com"
    r"(?:/|%2f)(?:user-attachments|[^/\s)\]>\"']{1,64}(?:/|%2f)[^/\s)\]>\"']{1,128}"
    r"(?:/|%2f)(?:archive|raw|releases(?:/|%2f)download))"
    r"(?:[^\s)\]>\"']{0,2048})",
    re.IGNORECASE,
)
_FORBIDDEN_REPO_URL_SEGS = frozenset({"archive", "raw"})
_FORBIDDEN_REF_CHARS = frozenset(" \t\r\n?%\\~^:*[")
_FORBIDDEN_PATH_CHARS = frozenset("\r\n\t\x00?%#\\")

_FAILURE_CONCLUSIONS = frozenset(
    {"failure", "timed_out", "cancelled", "action_required", "startup_failure"}
)
_PASSING_CONCLUSIONS = frozenset({"success", "neutral", "skipped"})
_DECISIVE_REVIEW_STATES = frozenset({"APPROVED", "CHANGES_REQUESTED", "DISMISSED"})
_VALID_PR_STATES = frozenset({"open", "closed"})
_VALID_CHECK_STATUSES = frozenset({"queued", "in_progress", "completed", "waiting", "pending"})
_VALID_COMMIT_STATES = frozenset({"error", "failure", "pending", "success"})

_REPO_PROP = {
    "type": "string",
    "pattern": REPO_ARG_PATTERN,
    "maxLength": 140,
}

OPERATIONS = {
    "github_repos_list": Operation(
        name="github_repos_list",
        description="List granted GitHub repositories in the workspace.",
        input_schema={
            "type": "object",
            "properties": {
                "limit": {"type": "integer", "minimum": 1, "maximum": MAX_LIMIT},
            },
        },
        effect=False,
    ),
    "github_repo_read": Operation(
        name="github_repo_read",
        description="Read metadata for one granted GitHub repository.",
        input_schema={
            "type": "object",
            "required": ["repo"],
            "properties": {
                "repo": _REPO_PROP,
            },
        },
        effect=False,
    ),
    "github_file_read": Operation(
        name="github_file_read",
        description="Read one UTF-8 file from a granted GitHub repository at an optional ref.",
        input_schema={
            "type": "object",
            "required": ["repo", "path"],
            "properties": {
                "repo": _REPO_PROP,
                "path": {"type": "string", "minLength": 1, "maxLength": MAX_PATH_LEN},
                "ref": {"type": "string", "minLength": 1, "maxLength": MAX_REF_LEN},
            },
        },
        effect=False,
    ),
    "github_prs_list": Operation(
        name="github_prs_list",
        description="List pull requests in a granted GitHub repository.",
        input_schema={
            "type": "object",
            "required": ["repo"],
            "properties": {
                "repo": _REPO_PROP,
                "state": {"type": "string", "enum": ["open", "closed", "all"]},
                "limit": {"type": "integer", "minimum": 1, "maximum": MAX_LIMIT},
            },
        },
        effect=False,
    ),
    "github_pr_read": Operation(
        name="github_pr_read",
        description=(
            "Read one pull request (metadata, clipped body, mergeable state, "
            "review decision, and changed file names) in a granted GitHub repository."
        ),
        input_schema={
            "type": "object",
            "required": ["repo", "number"],
            "properties": {
                "repo": _REPO_PROP,
                "number": {"type": "integer", "minimum": 1, "maximum": MAX_NUMBER},
            },
        },
        effect=False,
    ),
    "github_pr_diff_read": Operation(
        name="github_pr_diff_read",
        description="Read a clipped unified diff for one pull request in a granted repository.",
        input_schema={
            "type": "object",
            "required": ["repo", "number"],
            "properties": {
                "repo": _REPO_PROP,
                "number": {"type": "integer", "minimum": 1, "maximum": MAX_NUMBER},
            },
        },
        effect=False,
    ),
    "github_issues_list": Operation(
        name="github_issues_list",
        description="List issues (excluding pull requests) in a granted GitHub repository.",
        input_schema={
            "type": "object",
            "required": ["repo"],
            "properties": {
                "repo": _REPO_PROP,
                "state": {"type": "string", "enum": ["open", "closed", "all"]},
                "limit": {"type": "integer", "minimum": 1, "maximum": MAX_LIMIT},
            },
        },
        effect=False,
    ),
    "github_issue_read": Operation(
        name="github_issue_read",
        description="Read one GitHub issue and its last 20 comments in a granted repository.",
        input_schema={
            "type": "object",
            "required": ["repo", "number"],
            "properties": {
                "repo": _REPO_PROP,
                "number": {"type": "integer", "minimum": 1, "maximum": MAX_NUMBER},
            },
        },
        effect=False,
    ),
    "github_commits_list": Operation(
        name="github_commits_list",
        description="List recent commits in a granted GitHub repository at an optional ref.",
        input_schema={
            "type": "object",
            "required": ["repo"],
            "properties": {
                "repo": _REPO_PROP,
                "ref": {"type": "string", "minLength": 1, "maxLength": MAX_REF_LEN},
                "limit": {"type": "integer", "minimum": 1, "maximum": MAX_LIMIT},
            },
        },
        effect=False,
    ),
    "github_checks_read": Operation(
        name="github_checks_read",
        description="Read CI check runs and commit statuses for a ref in a granted repository.",
        input_schema={
            "type": "object",
            "required": ["repo", "ref"],
            "properties": {
                "repo": _REPO_PROP,
                "ref": {"type": "string", "minLength": 1, "maxLength": MAX_REF_LEN},
            },
        },
        effect=False,
    ),
}


def _has_control_char(value: str) -> bool:
    return any(
        ord(ch) < 32 or ord(ch) == 127 or unicodedata.category(ch).startswith("C") for ch in value
    )


def _valid_owner(value: str) -> bool:
    return isinstance(value, str) and bool(_OWNER_RE.fullmatch(value)) and "--" not in value


def _valid_repo_name(value: str) -> bool:
    return (
        isinstance(value, str)
        and bool(_REPO_NAME_RE.fullmatch(value))
        and value not in (".", "..")
        and ".." not in value
    )


def _parse_full_name(value: str) -> tuple[str, str] | None:
    if not isinstance(value, str) or "/" not in value:
        return None
    parts = value.split("/")
    if len(parts) != 2:
        return None
    owner, name = parts
    if not _valid_owner(owner) or not _valid_repo_name(name):
        return None
    return owner, name


def _normalize_path(path: str) -> str:
    if not isinstance(path, str) or not 1 <= len(path) <= MAX_PATH_LEN:
        raise Invalid()
    if _has_control_char(path) or any(ch in _FORBIDDEN_PATH_CHARS for ch in path):
        raise Invalid()
    if path.startswith("/") or path.endswith("/") or "//" in path or ".." in path:
        raise Invalid()
    segments = path.split("/")
    for seg in segments:
        if not seg or seg in (".", ".."):
            raise Invalid()
    return path


def _encode_repo_path(path: str) -> str:
    return "/".join(urllib.parse.quote(seg, safe="-._~") for seg in path.split("/"))


def _normalize_ref(ref: str) -> str:
    if not isinstance(ref, str) or not 1 <= len(ref) <= MAX_REF_LEN:
        raise Invalid()
    if _has_control_char(ref) or any(ch in _FORBIDDEN_REF_CHARS for ch in ref):
        raise Invalid()
    if (
        ref.startswith(("/", "-"))
        or ref.endswith(("/", ".", ".lock"))
        or "//" in ref
        or ".." in ref
        or "@{" in ref
        or ref == "@"
    ):
        raise Invalid()
    for seg in ref.split("/"):
        if not seg or seg in (".", "..") or seg.startswith(".") or seg.endswith(".lock"):
            raise Invalid()
    return ref


def _sanitize_text(text) -> str:
    if not isinstance(text, str):
        return ""
    cleaned = _GITHUB_ASSET_URL_RE.sub("[url removed]", text)
    cleaned = _GITHUB_DOWNLOAD_URL_RE.sub("[url removed]", cleaned)
    return _EMAIL_RE.sub("[redacted]", cleaned)


def _clean_short_text(value) -> str | None:
    if not isinstance(value, str):
        return None
    cleaned = _sanitize_text(value.strip())
    if not cleaned:
        return None
    return cleaned[:MAX_SHORT_TEXT]


def _clean_name(value) -> str | None:
    if not isinstance(value, str):
        return None
    stripped = value.strip()
    if not stripped or _EMAIL_RE.fullmatch(stripped):
        return None
    return _sanitize_text(stripped)[:MAX_SHORT_TEXT]


def _clean_login(value) -> str | None:
    if not isinstance(value, str):
        return None
    stripped = value.strip()
    if not stripped or not _LOGIN_RE.fullmatch(stripped) or "--" in stripped:
        return None
    return stripped


def _clean_sha(value) -> str | None:
    if isinstance(value, str) and _SHA_RE.fullmatch(value):
        return value.lower()
    return None


def _clean_timestamp(value) -> str | None:
    if isinstance(value, str) and _ISO_TIMESTAMP_RE.fullmatch(value):
        return value
    return None


def _clean_int(value) -> int | None:
    if type(value) is int and value >= 0:
        return value
    return None


def _clean_bool(value) -> bool | None:
    return value if type(value) is bool else None


def _safe_github_url(value) -> str:
    if not isinstance(value, str):
        return ""
    stripped = value.strip()
    if (
        not stripped
        or len(stripped) > MAX_URL_LEN
        or _has_control_char(stripped)
        or _EMAIL_RE.search(stripped)
        or _GITHUB_ASSET_URL_RE.search(stripped)
        or _GITHUB_DOWNLOAD_URL_RE.search(stripped)
    ):
        return ""
    try:
        parsed = urllib.parse.urlsplit(stripped)
        port = parsed.port
    except ValueError:
        return ""
    if (
        parsed.scheme != "https"
        or parsed.hostname != "github.com"
        or parsed.username is not None
        or parsed.password is not None
        or "@" in parsed.netloc
        or port not in (None, 443)
    ):
        return ""
    path_parts = [part.lower() for part in parsed.path.split("/") if part]
    if not path_parts:
        return ""
    if path_parts[0] == "user-attachments":
        return ""
    if len(path_parts) >= 3 and path_parts[2] in _FORBIDDEN_REPO_URL_SEGS:
        return ""
    if len(path_parts) >= 4 and path_parts[2] == "releases" and path_parts[3] == "download":
        return ""
    return stripped


def _nested_str(obj, *keys) -> str | None:
    current = obj
    for key in keys:
        if not isinstance(current, dict):
            return None
        current = current.get(key)
    return current if isinstance(current, str) else None


def _is_rate_limited(status: int, payload) -> bool:
    if status == 429:
        return True
    if status == 403 and isinstance(payload, dict):
        message = payload.get("message")
        if isinstance(message, str) and "rate limit" in message.lower():
            return True
    return False


def _derive_review_decision(reviews) -> str | None:
    if not isinstance(reviews, list):
        raise Unavailable()
    latest_by_reviewer: dict[str, str] = {}
    for review in reviews:
        if not isinstance(review, dict):
            continue
        state = review.get("state")
        if not isinstance(state, str) or state not in _DECISIVE_REVIEW_STATES:
            continue
        reviewer = _clean_login(_nested_str(review, "user", "login"))
        if reviewer is None:
            continue
        key = reviewer.lower()
        if state == "DISMISSED":
            latest_by_reviewer.pop(key, None)
        else:
            latest_by_reviewer[key] = state
    if any(state == "CHANGES_REQUESTED" for state in latest_by_reviewer.values()):
        return "CHANGES_REQUESTED"
    if any(state == "APPROVED" for state in latest_by_reviewer.values()):
        return "APPROVED"
    return None


def _compute_checks_state(check_runs: list[dict], statuses: list[dict]) -> str:
    if not check_runs and not statuses:
        return "none"
    has_failure = False
    has_pending = False
    for run in check_runs:
        status = run.get("status")
        conclusion = run.get("conclusion")
        if conclusion in _FAILURE_CONCLUSIONS:
            has_failure = True
        elif status != "completed" or conclusion is None or conclusion not in _PASSING_CONCLUSIONS:
            has_pending = True
    for item in statuses:
        state = item.get("state")
        if state in ("failure", "error"):
            has_failure = True
        elif state != "success":
            has_pending = True
    if has_failure:
        return "failure"
    if has_pending:
        return "pending"
    return "success"


class GitHubConnector(Connector):
    """Broker-side read-only connector for the GitHub REST API v3."""

    provider = "github"

    def __init__(self, transport):
        super().__init__(transport)

    @classmethod
    def live(cls, *, timeout=DEFAULT_TIMEOUT, credential=None):
        """Construct a live connector bound to api.github.com and TFW_GITHUB_TOKEN."""
        return cls(
            HttpTransport(
                BASE_URL,
                SECRET_ENV,
                scheme="Bearer",
                headers=DEFAULT_HEADERS,
                timeout=timeout,
                credential=credential,
            )
        )

    def operations(self):
        return dict(OPERATIONS)

    def _allowed_repos(self, grant) -> dict[str, tuple[str, str]]:
        """Return `{lower_full_name: (owner, repo)}` permitted inside `grant.workspace`."""
        if grant.provider != self.provider or not _valid_owner(grant.workspace):
            raise Denied()
        workspace_lower = grant.workspace.lower()
        allowed: dict[str, tuple[str, str]] = {}
        for resource in grant.resources:
            parsed = _parse_full_name(resource)
            if parsed is None:
                continue
            owner, name = parsed
            if owner.lower() == workspace_lower:
                allowed[f"{owner}/{name}".lower()] = (owner, name)
        if not allowed:
            raise Denied()
        return allowed

    def _resolve_repo(self, grant, repo_arg: str) -> tuple[str, str, str]:
        """Validate `repo_arg` against syntax and the caller's grant before any I/O."""
        allowed = self._allowed_repos(grant)
        if not isinstance(repo_arg, str):
            raise Invalid()
        if "/" in repo_arg:
            parsed = _parse_full_name(repo_arg)
            if parsed is None:
                raise Invalid()
            owner, name = parsed
        else:
            if not _valid_repo_name(repo_arg):
                raise Invalid()
            owner, name = grant.workspace, repo_arg

        key = f"{owner}/{name}".lower()
        if owner.lower() != grant.workspace.lower() or key not in allowed:
            raise Denied()
        granted_owner, granted_name = allowed[key]
        return granted_owner, granted_name, f"{granted_owner}/{granted_name}"

    def call(self, grant, name, arguments):
        if grant.provider != self.provider:
            raise Denied()
        operation = self.operations().get(name)
        if operation is None:
            raise Denied()
        self._allowed_repos(grant)
        check_arguments(operation, arguments)
        return self.run(grant, operation, arguments)

    def run(self, grant, operation, arguments):
        self._allowed_repos(grant)
        handlers = {
            "github_repos_list": self._repos_list,
            "github_repo_read": self._repo_read,
            "github_file_read": self._file_read,
            "github_prs_list": self._prs_list,
            "github_pr_read": self._pr_read,
            "github_pr_diff_read": self._pr_diff_read,
            "github_issues_list": self._issues_list,
            "github_issue_read": self._issue_read,
            "github_commits_list": self._commits_list,
            "github_checks_read": self._checks_read,
        }
        handler = handlers.get(operation.name)
        if handler is None:
            raise Denied()
        return handler(grant, arguments)

    def _get(self, path: str, *, query=None, allow_empty_repo_409: bool = False):
        status, payload = self.transport.send("GET", path, query=query)
        if status == 200:
            return payload
        if status == 404:
            raise Denied()
        if allow_empty_repo_409 and status == 409 and isinstance(payload, dict):
            msg = payload.get("message")
            if isinstance(msg, str) and "empty" in msg.lower():
                return []
        if _is_rate_limited(status, payload):
            raise Unavailable(RATE_LIMITED_MESSAGE)
        raise Unavailable()

    @staticmethod
    def _verify_repo_object(raw_repo: dict, expected_owner: str, expected_name: str) -> str:
        full_name = raw_repo.get("full_name")
        parsed = _parse_full_name(full_name) if isinstance(full_name, str) else None
        if parsed is None:
            raise Unavailable()
        ret_owner, ret_name = parsed
        owner_login = _nested_str(raw_repo, "owner", "login")
        if owner_login is not None and owner_login.lower() != ret_owner.lower():
            raise Denied()
        if ret_owner.lower() != expected_owner.lower() or ret_name.lower() != expected_name.lower():
            raise Denied()
        return f"{ret_owner}/{ret_name}"

    @staticmethod
    def _check_optional_repo_match(raw_repo, expected_full_lower: str) -> None:
        if not isinstance(raw_repo, dict):
            return
        full_name = raw_repo.get("full_name")
        if isinstance(full_name, str) and full_name.lower() != expected_full_lower:
            raise Denied()

    def _project_repo_summary(self, raw: dict, full_name: str) -> dict:
        _, repo_name = full_name.split("/", 1)
        return {
            "full_name": full_name,
            "name": repo_name,
            "description": _clean_short_text(raw.get("description")) or "",
            "default_branch": _clean_short_text(raw.get("default_branch")),
            "private": _clean_bool(raw.get("private")),
            "archived": _clean_bool(raw.get("archived")),
            "pushed_at": _clean_timestamp(raw.get("pushed_at")),
            "updated_at": _clean_timestamp(raw.get("updated_at")),
            "html_url": _safe_github_url(raw.get("html_url")),
        }

    def _repos_list(self, grant, arguments):
        allowed = self._allowed_repos(grant)
        limit = arguments.get("limit", DEFAULT_REPOS_LIMIT)
        workspace_lower = grant.workspace.lower()

        repos: list[dict] = []
        seen: set[str] = set()
        truncated = False

        for page in range(1, MAX_REPO_PAGES + 1):
            payload = self._get(
                "/user/repos",
                query={
                    "per_page": MAX_PER_PAGE,
                    "page": page,
                    "sort": "updated",
                    "direction": "desc",
                },
            )
            if not isinstance(payload, list):
                raise Unavailable()
            for item in payload:
                if not isinstance(item, dict):
                    continue
                full_name = item.get("full_name")
                parsed = _parse_full_name(full_name) if isinstance(full_name, str) else None
                if parsed is None:
                    continue
                owner, name = parsed
                owner_login = _nested_str(item, "owner", "login")
                if owner_login is not None and owner_login.lower() != owner.lower():
                    continue
                key = f"{owner}/{name}".lower()
                if owner.lower() != workspace_lower or key not in allowed or key in seen:
                    continue
                seen.add(key)
                if len(repos) < limit:
                    repos.append(self._project_repo_summary(item, f"{owner}/{name}"))
                else:
                    truncated = True

            if truncated or len(seen) >= len(allowed):
                break
            if len(payload) < MAX_PER_PAGE:
                break
            if page == MAX_REPO_PAGES:
                truncated = True

        return {
            "repos": repos,
            "returned": len(repos),
            "truncated": truncated,
        }

    def _repo_read(self, grant, arguments):
        owner, name, _ = self._resolve_repo(grant, arguments["repo"])
        payload = self._get(f"/repos/{owner}/{name}")
        if not isinstance(payload, dict):
            raise Unavailable()
        full_name = self._verify_repo_object(payload, owner, name)
        summary = self._project_repo_summary(payload, full_name)

        topics: list[str] = []
        raw_topics = payload.get("topics")
        if isinstance(raw_topics, list):
            for topic in raw_topics[:MAX_TOPICS]:
                cleaned = _clean_short_text(topic)
                if cleaned is not None:
                    topics.append(cleaned)

        summary.update(
            {
                "fork": _clean_bool(payload.get("fork")),
                "language": _clean_short_text(payload.get("language")),
                "topics": topics,
                "open_issues_count": _clean_int(payload.get("open_issues_count")),
            }
        )
        return summary

    def _file_read(self, grant, arguments):
        owner, name, canonical_repo = self._resolve_repo(grant, arguments["repo"])
        norm_path = _normalize_path(arguments["path"])
        ref = _normalize_ref(arguments["ref"]) if "ref" in arguments else None

        encoded_path = _encode_repo_path(norm_path)
        query = {"ref": ref} if ref is not None else None
        payload = self._get(f"/repos/{owner}/{name}/contents/{encoded_path}", query=query)
        if isinstance(payload, list):
            raise Invalid()
        if not isinstance(payload, dict):
            raise Unavailable()
        if payload.get("type") != "file":
            raise Invalid()

        returned_path = payload.get("path")
        if not isinstance(returned_path, str) or returned_path != norm_path:
            raise Unavailable()

        size = _clean_int(payload.get("size"))
        if size is None:
            raise Unavailable()

        encoding = payload.get("encoding")
        raw_content = payload.get("content")
        binary = False
        truncated = False
        content_text = ""

        if size > MAX_FILE_BYTES or encoding == "none":
            truncated = True
        elif encoding == "base64" and isinstance(raw_content, str):
            b64_clean = "".join(raw_content.split())
            if len(b64_clean) > ((MAX_FILE_BYTES * 4) // 3) + 16:
                truncated = True
            else:
                try:
                    raw_bytes = base64.b64decode(b64_clean, validate=True)
                except (binascii.Error, ValueError):
                    raise Unavailable() from None
                if len(raw_bytes) > MAX_FILE_BYTES:
                    truncated = True
                elif b"\x00" in raw_bytes:
                    binary = True
                else:
                    decoded = raw_bytes.decode("utf-8", errors="replace")
                    sanitized = _sanitize_text(decoded)
                    truncated = len(sanitized) > MAX_TEXT
                    content_text = clip(sanitized)
        elif size == 0 and (raw_content is None or raw_content == ""):
            content_text = ""
        else:
            raise Unavailable()

        return {
            "repo": canonical_repo,
            "path": returned_path,
            "ref": ref,
            "sha": _clean_sha(payload.get("sha")),
            "size": size,
            "content": content_text,
            "truncated": truncated,
            "binary": binary,
            "html_url": _safe_github_url(payload.get("html_url")),
        }

    def _prs_list(self, grant, arguments):
        owner, name, canonical_repo = self._resolve_repo(grant, arguments["repo"])
        state = arguments.get("state", "open")
        limit = arguments.get("limit", DEFAULT_LIMIT)
        expected_lower = canonical_repo.lower()

        per_page = min(limit + 1, MAX_PER_PAGE)
        payload = self._get(
            f"/repos/{owner}/{name}/pulls",
            query={
                "state": state,
                "sort": "updated",
                "direction": "desc",
                "per_page": per_page,
                "page": 1,
            },
        )
        if not isinstance(payload, list):
            raise Unavailable()

        prs: list[dict] = []
        for item in payload[:limit]:
            if not isinstance(item, dict):
                raise Unavailable()
            base_obj = item.get("base")
            if isinstance(base_obj, dict):
                self._check_optional_repo_match(base_obj.get("repo"), expected_lower)
            number = _clean_int(item.get("number"))
            pr_state = item.get("state")
            if number is None or number < 1 or pr_state not in _VALID_PR_STATES:
                raise Unavailable()
            prs.append(
                {
                    "number": number,
                    "title": _clean_short_text(item.get("title")) or "",
                    "state": pr_state,
                    "draft": _clean_bool(item.get("draft")),
                    "author": _clean_login(_nested_str(item, "user", "login")),
                    "base": _clean_short_text(_nested_str(item, "base", "ref")),
                    "head": _clean_short_text(_nested_str(item, "head", "ref")),
                    "created_at": _clean_timestamp(item.get("created_at")),
                    "updated_at": _clean_timestamp(item.get("updated_at")),
                    "html_url": _safe_github_url(item.get("html_url")),
                }
            )

        truncated = len(payload) > limit or (limit == MAX_LIMIT and len(payload) == MAX_PER_PAGE)
        return {
            "repo": canonical_repo,
            "state": state,
            "prs": prs,
            "returned": len(prs),
            "truncated": truncated,
        }

    def _pr_read(self, grant, arguments):
        owner, name, canonical_repo = self._resolve_repo(grant, arguments["repo"])
        number = arguments["number"]
        expected_lower = canonical_repo.lower()

        pr = self._get(f"/repos/{owner}/{name}/pulls/{number}")
        if not isinstance(pr, dict):
            raise Unavailable()
        base_obj = pr.get("base")
        if isinstance(base_obj, dict):
            self._check_optional_repo_match(base_obj.get("repo"), expected_lower)
        returned_num = _clean_int(pr.get("number"))
        pr_state = pr.get("state")
        if returned_num != number or pr_state not in _VALID_PR_STATES:
            raise Unavailable()

        files_payload = self._get(
            f"/repos/{owner}/{name}/pulls/{number}/files",
            query={"per_page": MAX_CHANGED_FILES, "page": 1},
        )
        if not isinstance(files_payload, list):
            raise Unavailable()

        changed_files: list[str] = []
        for entry in files_payload[:MAX_CHANGED_FILES]:
            if not isinstance(entry, dict):
                continue
            fname = entry.get("filename")
            if isinstance(fname, str) and fname.strip():
                changed_files.append(_sanitize_text(fname.strip())[:MAX_PATH_LEN])

        reviews_payload = self._get(
            f"/repos/{owner}/{name}/pulls/{number}/reviews",
            query={"per_page": MAX_PER_PAGE, "page": 1},
        )
        review_decision = _derive_review_decision(reviews_payload)

        changed_files_count = _clean_int(pr.get("changed_files"))
        if changed_files_count is None:
            changed_files_count = len(changed_files)
        changed_files_truncated = (
            changed_files_count > len(changed_files) or len(files_payload) > MAX_CHANGED_FILES
        )

        return {
            "repo": canonical_repo,
            "number": number,
            "title": _clean_short_text(pr.get("title")) or "",
            "body": clip(_sanitize_text(pr.get("body") or "")),
            "state": pr_state,
            "draft": _clean_bool(pr.get("draft")),
            "merged": _clean_bool(pr.get("merged")),
            "author": _clean_login(_nested_str(pr, "user", "login")),
            "base": {
                "ref": _clean_short_text(_nested_str(pr, "base", "ref")),
                "sha": _clean_sha(_nested_str(pr, "base", "sha")),
            },
            "head": {
                "ref": _clean_short_text(_nested_str(pr, "head", "ref")),
                "sha": _clean_sha(_nested_str(pr, "head", "sha")),
            },
            "mergeable": _clean_bool(pr.get("mergeable")),
            "mergeable_state": _clean_short_text(pr.get("mergeable_state")),
            "review_decision": review_decision,
            "changed_files": changed_files,
            "changed_files_count": changed_files_count,
            "changed_files_truncated": changed_files_truncated,
            "additions": _clean_int(pr.get("additions")) or 0,
            "deletions": _clean_int(pr.get("deletions")) or 0,
            "created_at": _clean_timestamp(pr.get("created_at")),
            "updated_at": _clean_timestamp(pr.get("updated_at")),
            "html_url": _safe_github_url(pr.get("html_url")),
        }

    def _pr_diff_read(self, grant, arguments):
        owner, name, canonical_repo = self._resolve_repo(grant, arguments["repo"])
        number = arguments["number"]

        chunks: list[str] = []
        total_len = 0
        files_included = 0
        truncated = False

        for page in range(1, MAX_DIFF_PAGES + 1):
            files_payload = self._get(
                f"/repos/{owner}/{name}/pulls/{number}/files",
                query={"per_page": MAX_PER_PAGE, "page": page},
            )
            if not isinstance(files_payload, list):
                raise Unavailable()

            for entry in files_payload:
                if not isinstance(entry, dict):
                    continue
                raw_name = entry.get("filename")
                if not isinstance(raw_name, str) or not raw_name.strip():
                    continue
                filename = _sanitize_text(raw_name.strip())[:MAX_PATH_LEN]
                raw_prev = entry.get("previous_filename")
                prev_name = (
                    _sanitize_text(raw_prev.strip())[:MAX_PATH_LEN]
                    if isinstance(raw_prev, str) and raw_prev.strip()
                    else filename
                )
                status = _clean_short_text(entry.get("status")) or "modified"
                patch = entry.get("patch")
                if isinstance(patch, str) and patch:
                    body = _sanitize_text(patch)
                else:
                    body = f"[patch omitted by GitHub ({status})]"
                    truncated = True

                section = f"diff --git a/{prev_name} b/{filename}\n--- a/{prev_name}\n+++ b/{filename}\n{body}\n"
                chunks.append(section)
                total_len += len(section)
                files_included += 1
                if total_len > MAX_TEXT:
                    truncated = True
                    break

            if total_len > MAX_TEXT:
                break
            if len(files_payload) < MAX_PER_PAGE:
                break
            if page == MAX_DIFF_PAGES:
                truncated = True

        assembled = "".join(chunks)
        if len(assembled) > MAX_TEXT:
            truncated = True
        return {
            "repo": canonical_repo,
            "number": number,
            "diff": clip(assembled),
            "truncated": truncated,
            "files_included": files_included,
        }

    @staticmethod
    def _project_labels(raw_labels) -> list[str]:
        if not isinstance(raw_labels, list):
            return []
        labels: list[str] = []
        for item in raw_labels[:MAX_LABELS]:
            if isinstance(item, dict):
                cleaned = _clean_short_text(item.get("name"))
                if cleaned is not None:
                    labels.append(cleaned)
        return labels

    @staticmethod
    def _project_assignees(raw_assignees) -> list[str]:
        if not isinstance(raw_assignees, list):
            return []
        assignees: list[str] = []
        for item in raw_assignees[:MAX_ASSIGNEES]:
            if isinstance(item, dict):
                login = _clean_login(item.get("login"))
                if login is not None:
                    assignees.append(login)
        return assignees

    @staticmethod
    def _check_optional_repo_url(repo_url, expected_full_lower: str) -> None:
        if isinstance(repo_url, str) and repo_url:
            expected_url = f"https://api.github.com/repos/{expected_full_lower}"
            if repo_url.rstrip("/").lower() != expected_url:
                raise Denied()

    def _issues_list(self, grant, arguments):
        owner, name, canonical_repo = self._resolve_repo(grant, arguments["repo"])
        state = arguments.get("state", "open")
        limit = arguments.get("limit", DEFAULT_LIMIT)
        expected_lower = canonical_repo.lower()

        issues: list[dict] = []
        truncated = False

        for page in range(1, MAX_ISSUE_PAGES + 1):
            payload = self._get(
                f"/repos/{owner}/{name}/issues",
                query={
                    "state": state,
                    "sort": "updated",
                    "direction": "desc",
                    "per_page": MAX_PER_PAGE,
                    "page": page,
                },
            )
            if not isinstance(payload, list):
                raise Unavailable()

            for item in payload:
                if not isinstance(item, dict):
                    raise Unavailable()
                self._check_optional_repo_url(item.get("repository_url"), expected_lower)
                # GitHub's /issues endpoint includes pull requests with a `pull_request` key.
                if "pull_request" in item:
                    continue
                number = _clean_int(item.get("number"))
                issue_state = item.get("state")
                if number is None or number < 1 or issue_state not in _VALID_PR_STATES:
                    raise Unavailable()
                if len(issues) >= limit:
                    truncated = True
                    break
                issues.append(
                    {
                        "number": number,
                        "title": _clean_short_text(item.get("title")) or "",
                        "state": issue_state,
                        "author": _clean_login(_nested_str(item, "user", "login")),
                        "labels": self._project_labels(item.get("labels")),
                        "assignees": self._project_assignees(item.get("assignees")),
                        "comments_count": _clean_int(item.get("comments")) or 0,
                        "created_at": _clean_timestamp(item.get("created_at")),
                        "updated_at": _clean_timestamp(item.get("updated_at")),
                        "html_url": _safe_github_url(item.get("html_url")),
                    }
                )

            if truncated:
                break
            if len(payload) < MAX_PER_PAGE:
                break
            if len(issues) >= limit:
                truncated = True
                break
            if page == MAX_ISSUE_PAGES:
                truncated = True

        return {
            "repo": canonical_repo,
            "state": state,
            "issues": issues,
            "returned": len(issues),
            "truncated": truncated,
        }

    def _fetch_last_comments(self, owner: str, name: str, number: int, total_hint: int | None):
        if total_hint == 0:
            return []

        if total_hint is None or total_hint <= MAX_PER_PAGE:
            raw = self._get(
                f"/repos/{owner}/{name}/issues/{number}/comments",
                query={"per_page": MAX_PER_PAGE, "page": 1},
            )
            if not isinstance(raw, list):
                raise Unavailable()
            combined = raw
        else:
            last_page = min((total_hint + MAX_PER_PAGE - 1) // MAX_PER_PAGE, MAX_COMMENT_PAGE)
            last_items = self._get(
                f"/repos/{owner}/{name}/issues/{number}/comments",
                query={"per_page": MAX_PER_PAGE, "page": last_page},
            )
            if not isinstance(last_items, list):
                raise Unavailable()
            combined = last_items
            if len(last_items) < MAX_COMMENTS and last_page > 1:
                prev_items = self._get(
                    f"/repos/{owner}/{name}/issues/{number}/comments",
                    query={"per_page": MAX_PER_PAGE, "page": last_page - 1},
                )
                if not isinstance(prev_items, list):
                    raise Unavailable()
                combined = prev_items + last_items

        comments: list[dict] = []
        for entry in combined[-MAX_COMMENTS:]:
            if not isinstance(entry, dict):
                continue
            comments.append(
                {
                    "id": _clean_int(entry.get("id")),
                    "author": _clean_login(_nested_str(entry, "user", "login")),
                    "created_at": _clean_timestamp(entry.get("created_at")),
                    "updated_at": _clean_timestamp(entry.get("updated_at")),
                    "body": clip(_sanitize_text(entry.get("body") or "")),
                }
            )
        return comments

    def _issue_read(self, grant, arguments):
        owner, name, canonical_repo = self._resolve_repo(grant, arguments["repo"])
        number = arguments["number"]
        expected_lower = canonical_repo.lower()

        issue = self._get(f"/repos/{owner}/{name}/issues/{number}")
        if not isinstance(issue, dict):
            raise Unavailable()
        self._check_optional_repo_url(issue.get("repository_url"), expected_lower)
        returned_num = _clean_int(issue.get("number"))
        issue_state = issue.get("state")
        if returned_num != number or issue_state not in _VALID_PR_STATES:
            raise Unavailable()

        comments_count = _clean_int(issue.get("comments"))
        comments = self._fetch_last_comments(owner, name, number, comments_count)

        return {
            "repo": canonical_repo,
            "number": number,
            "title": _clean_short_text(issue.get("title")) or "",
            "body": clip(_sanitize_text(issue.get("body") or "")),
            "state": issue_state,
            "author": _clean_login(_nested_str(issue, "user", "login")),
            "labels": self._project_labels(issue.get("labels")),
            "assignees": self._project_assignees(issue.get("assignees")),
            "comments_count": comments_count if comments_count is not None else len(comments),
            "comments": comments,
            "created_at": _clean_timestamp(issue.get("created_at")),
            "updated_at": _clean_timestamp(issue.get("updated_at")),
            "html_url": _safe_github_url(issue.get("html_url")),
        }

    def _commits_list(self, grant, arguments):
        owner, name, canonical_repo = self._resolve_repo(grant, arguments["repo"])
        ref = _normalize_ref(arguments["ref"]) if "ref" in arguments else None
        limit = arguments.get("limit", DEFAULT_LIMIT)

        per_page = min(limit + 1, MAX_PER_PAGE)
        query = {"per_page": per_page, "page": 1}
        if ref is not None:
            query["sha"] = ref

        payload = self._get(
            f"/repos/{owner}/{name}/commits",
            query=query,
            allow_empty_repo_409=True,
        )
        if not isinstance(payload, list):
            raise Unavailable()

        commits: list[dict] = []
        for item in payload[:limit]:
            if not isinstance(item, dict):
                raise Unavailable()
            sha = _clean_sha(item.get("sha"))
            if sha is None:
                raise Unavailable()
            commit_obj = item.get("commit")
            if not isinstance(commit_obj, dict):
                raise Unavailable()
            author_login = _clean_login(_nested_str(item, "author", "login"))
            author_name = author_login or _clean_name(_nested_str(commit_obj, "author", "name"))
            commit_date = _clean_timestamp(_nested_str(commit_obj, "author", "date")) or (
                _clean_timestamp(_nested_str(commit_obj, "committer", "date"))
            )
            commits.append(
                {
                    "sha": sha,
                    "message": clip(_sanitize_text(commit_obj.get("message") or "")),
                    "author": author_name,
                    "date": commit_date,
                    "html_url": _safe_github_url(item.get("html_url")),
                }
            )

        truncated = len(payload) > limit or (limit == MAX_LIMIT and len(payload) == MAX_PER_PAGE)
        return {
            "repo": canonical_repo,
            "ref": ref,
            "commits": commits,
            "returned": len(commits),
            "truncated": truncated,
        }

    def _checks_read(self, grant, arguments):
        owner, name, canonical_repo = self._resolve_repo(grant, arguments["repo"])
        ref = _normalize_ref(arguments["ref"])
        encoded_ref = urllib.parse.quote(ref, safe="")
        expected_lower = canonical_repo.lower()

        check_runs_payload = self._get_or_missing_ref(
            f"/repos/{owner}/{name}/commits/{encoded_ref}/check-runs",
            query={"per_page": MAX_CHECKS, "page": 1},
        )
        status_payload = self._get_or_missing_ref(
            f"/repos/{owner}/{name}/commits/{encoded_ref}/status",
            query={"per_page": MAX_STATUSES, "page": 1},
        )
        if not isinstance(check_runs_payload, dict) or not isinstance(status_payload, dict):
            raise Unavailable()

        self._check_optional_repo_match(status_payload.get("repository"), expected_lower)

        raw_runs = check_runs_payload.get("check_runs")
        if not isinstance(raw_runs, list):
            raise Unavailable()
        check_runs: list[dict] = []
        first_head_sha = None
        for run in raw_runs[:MAX_CHECKS]:
            if not isinstance(run, dict):
                continue
            if first_head_sha is None:
                first_head_sha = _clean_sha(run.get("head_sha"))
            run_status = run.get("status")
            clean_status = run_status if run_status in _VALID_CHECK_STATUSES else None
            conclusion = _clean_short_text(run.get("conclusion"))
            check_runs.append(
                {
                    "name": _clean_short_text(run.get("name")) or "",
                    "status": clean_status,
                    "conclusion": conclusion,
                    "started_at": _clean_timestamp(run.get("started_at")),
                    "completed_at": _clean_timestamp(run.get("completed_at")),
                    "html_url": _safe_github_url(run.get("html_url")),
                }
            )

        raw_statuses = status_payload.get("statuses")
        if not isinstance(raw_statuses, list):
            raise Unavailable()
        statuses: list[dict] = []
        for entry in raw_statuses[:MAX_STATUSES]:
            if not isinstance(entry, dict):
                continue
            st = entry.get("state")
            clean_st = st if st in _VALID_COMMIT_STATES else None
            statuses.append(
                {
                    "context": _clean_short_text(entry.get("context")) or "",
                    "state": clean_st,
                    "description": _clean_short_text(entry.get("description")) or "",
                    "updated_at": _clean_timestamp(entry.get("updated_at")),
                }
            )

        check_runs_total = _clean_int(check_runs_payload.get("total_count"))
        if check_runs_total is None:
            check_runs_total = len(check_runs)
        statuses_total = _clean_int(status_payload.get("total_count"))
        if statuses_total is None:
            statuses_total = len(statuses)

        raw_commit_state = status_payload.get("state")
        commit_status_state = raw_commit_state if raw_commit_state in _VALID_COMMIT_STATES else None
        sha = _clean_sha(status_payload.get("sha")) or first_head_sha
        overall_state = _compute_checks_state(check_runs, statuses)
        truncated = check_runs_total > len(check_runs) or statuses_total > len(statuses)

        return {
            "repo": canonical_repo,
            "ref": ref,
            "sha": sha,
            "state": overall_state,
            "commit_status_state": commit_status_state,
            "check_runs_total": check_runs_total,
            "check_runs": check_runs,
            "statuses_total": statuses_total,
            "statuses": statuses,
            "truncated": truncated,
        }

    def _get_or_missing_ref(self, path: str, *, query=None):
        status, payload = self.transport.send("GET", path, query=query)
        if status == 200:
            return payload
        if status == 404:
            raise Denied()
        if status == 422 and isinstance(payload, dict):
            msg = payload.get("message")
            if isinstance(msg, str) and "no commit found" in msg.lower():
                raise Denied()
        if _is_rate_limited(status, payload):
            raise Unavailable(RATE_LIMITED_MESSAGE)
        raise Unavailable()


live = GitHubConnector.live
