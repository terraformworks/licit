"""In-process fake of the GitHub REST API v3 for connector tests.

Inferred · Gateway builder L1, 15 Dec 2026. Models the GitHub REST API v3
endpoints, pagination (`per_page`/`page`), base64 contents, PR files/reviews,
issue comments, commits, and check-runs/combined-status responses verified
against GitHub Docs on 15 Dec 2026. Never touches the network or credentials.
"""

import base64
import re
import urllib.parse

from ..base import MAX_TEXT

DEFAULT_OWNER = "acme"
GRANTED_REPO = "acme/gateway"
SECOND_GRANTED_REPO = "acme/docs"
UNGRANTED_REPO = "acme/secrets-ops"
FOREIGN_REPO = "other-org/foreign-repo"

SHA_MAIN = "1111111111111111111111111111111111111111"
SHA_FEAT = "2222222222222222222222222222222222222222"
SHA_PREV = "3333333333333333333333333333333333333333"

_REPO_RE = re.compile(r"^/repos/([^/]+)/([^/]+)(?:/(.*))?$")


def _b64_lines(raw: bytes) -> str:
    encoded = base64.b64encode(raw).decode("ascii")
    return "\n".join(encoded[i : i + 60] for i in range(0, len(encoded), 60)) + "\n"


def _user(login: str, *, email_addr: str = "dev@example.com") -> dict:
    return {
        "login": login,
        "id": 1001,
        "avatar_url": f"https://avatars.githubusercontent.com/u/1001?v=4&u={login}",
        "gravatar_id": "abc123",
        "email": email_addr,
        "html_url": f"https://github.com/{login}",
    }


def _repo_obj(
    owner: str,
    name: str,
    *,
    description: str = "",
    private: bool = True,
    archived: bool = False,
    fork: bool = False,
    default_branch: str = "main",
    language: str | None = "Python",
    topics: list[str] | None = None,
    open_issues_count: int = 3,
    pushed_at: str = "2026-12-15T00:00:00Z",
    updated_at: str = "2026-12-15T00:10:00Z",
) -> dict:
    full = f"{owner}/{name}"
    return {
        "id": 9000 + len(full),
        "name": name,
        "full_name": full,
        "owner": _user(owner, email_addr=f"{owner}@example.com"),
        "private": private,
        "archived": archived,
        "fork": fork,
        "description": description,
        "default_branch": default_branch,
        "language": language,
        "topics": list(topics or ["gateway", "python"]),
        "open_issues_count": open_issues_count,
        "pushed_at": pushed_at,
        "updated_at": updated_at,
        "html_url": f"https://github.com/{full}",
        "downloads_url": f"https://api.github.com/repos/{full}/downloads",
        "archive_url": f"https://api.github.com/repos/{full}/{{archive_format}}{{/ref}}",
        "clone_url": f"https://github.com/{full}.git",
        "ssh_url": f"git@github.com:{full}.git",
    }


def default_state() -> dict:
    """Build synthetic GitHub repositories, files, PRs, issues, commits, and checks."""
    repos = {
        GRANTED_REPO.lower(): _repo_obj(
            DEFAULT_OWNER,
            "gateway",
            description=(
                "Company gateway repo contact owner@example.com "
                "https://avatars.githubusercontent.com/u/1"
            ),
            updated_at="2026-12-15T01:00:00Z",
        ),
        SECOND_GRANTED_REPO.lower(): _repo_obj(
            DEFAULT_OWNER,
            "docs",
            description="Architecture docs",
            private=False,
            updated_at="2026-12-14T22:00:00Z",
        ),
        UNGRANTED_REPO.lower(): _repo_obj(
            DEFAULT_OWNER,
            "secrets-ops",
            description="Restricted ops repo that must never leak",
            updated_at="2026-12-15T02:00:00Z",
        ),
        FOREIGN_REPO.lower(): _repo_obj(
            "other-org",
            "foreign-repo",
            description="Foreign organization repo",
            updated_at="2026-12-15T03:00:00Z",
        ),
    }

    long_file_text = (
        "Header contact dev@example.com and https://raw.githubusercontent.com/a/b/main/x.txt\n"
        + ("a" * (MAX_TEXT + 200))
    ).encode("utf-8")

    files = {
        (GRANTED_REPO.lower(), "README.md", None): {
            "type": "file",
            "encoding": "base64",
            "size": 95,
            "name": "README.md",
            "path": "README.md",
            "sha": SHA_MAIN,
            "content": _b64_lines(
                b"# Gateway\nContact alex@example.com or "
                b"https://avatars.githubusercontent.com/u/42\n"
            ),
            "html_url": f"https://github.com/{GRANTED_REPO}/blob/main/README.md",
            "download_url": f"https://raw.githubusercontent.com/{GRANTED_REPO}/main/README.md?token=TFW_PLANTED_DL_1",
        },
        (GRANTED_REPO.lower(), "README.md", "feat/github"): {
            "type": "file",
            "encoding": "base64",
            "size": 24,
            "name": "README.md",
            "path": "README.md",
            "sha": SHA_FEAT,
            "content": _b64_lines(b"# Gateway (feat/github)\n"),
            "html_url": f"https://github.com/{GRANTED_REPO}/blob/feat/github/README.md",
            "download_url": f"https://raw.githubusercontent.com/{GRANTED_REPO}/feat/github/README.md",
        },
        (GRANTED_REPO.lower(), "docs/long.txt", None): {
            "type": "file",
            "encoding": "base64",
            "size": len(long_file_text),
            "name": "long.txt",
            "path": "docs/long.txt",
            "sha": SHA_PREV,
            "content": _b64_lines(long_file_text),
            "html_url": f"https://github.com/{GRANTED_REPO}/blob/main/docs/long.txt",
            "download_url": f"https://raw.githubusercontent.com/{GRANTED_REPO}/main/docs/long.txt",
        },
        (GRANTED_REPO.lower(), "assets/logo.bin", None): {
            "type": "file",
            "encoding": "base64",
            "size": 8,
            "name": "logo.bin",
            "path": "assets/logo.bin",
            "sha": SHA_PREV,
            "content": _b64_lines(b"\x89PNG\x00\x01\x02\x03"),
            "html_url": f"https://github.com/{GRANTED_REPO}/blob/main/assets/logo.bin",
            "download_url": f"https://raw.githubusercontent.com/{GRANTED_REPO}/main/assets/logo.bin",
        },
        (GRANTED_REPO.lower(), "blobs/huge.txt", None): {
            "type": "file",
            "encoding": "none",
            "size": 2_500_000,
            "name": "huge.txt",
            "path": "blobs/huge.txt",
            "sha": SHA_PREV,
            "content": "",
            "html_url": f"https://github.com/{GRANTED_REPO}/blob/main/blobs/huge.txt",
            "download_url": f"https://raw.githubusercontent.com/{GRANTED_REPO}/main/blobs/huge.txt",
        },
        (GRANTED_REPO.lower(), "connectors", None): [
            {"type": "file", "name": "base.py", "path": "connectors/base.py"},
            {"type": "file", "name": "github.py", "path": "connectors/github.py"},
        ],
    }

    prs = {
        GRANTED_REPO.lower(): [
            {
                "number": 118,
                "title": "Add read-only GitHub connector for owner@example.com",
                "body": (
                    "Implements GitHub reads with https://github.com/user-attachments/assets/99 "
                    "and alex%40example.com " + ("p" * (MAX_TEXT + 50))
                ),
                "state": "open",
                "draft": False,
                "merged": False,
                "user": _user("alex"),
                "base": {
                    "ref": "main",
                    "sha": SHA_MAIN,
                    "repo": {"full_name": GRANTED_REPO},
                },
                "head": {
                    "ref": "feat/github",
                    "sha": SHA_FEAT,
                    "repo": {"full_name": GRANTED_REPO},
                },
                "mergeable": True,
                "mergeable_state": "clean",
                "changed_files": 2,
                "additions": 420,
                "deletions": 12,
                "created_at": "2026-12-14T18:00:00Z",
                "updated_at": "2026-12-15T00:30:00Z",
                "html_url": f"https://github.com/{GRANTED_REPO}/pull/118",
                "diff_url": f"https://github.com/{GRANTED_REPO}/pull/118.diff",
                "patch_url": f"https://github.com/{GRANTED_REPO}/pull/118.patch",
            },
            {
                "number": 117,
                "title": "Earlier merged PR",
                "body": "Merged cleanly.",
                "state": "closed",
                "draft": False,
                "merged": True,
                "user": _user("dependabot[bot]"),
                "base": {
                    "ref": "main",
                    "sha": SHA_PREV,
                    "repo": {"full_name": GRANTED_REPO},
                },
                "head": {
                    "ref": "deps/bump",
                    "sha": SHA_MAIN,
                    "repo": {"full_name": GRANTED_REPO},
                },
                "mergeable": None,
                "mergeable_state": "unknown",
                "changed_files": 1,
                "additions": 5,
                "deletions": 5,
                "created_at": "2026-12-13T10:00:00Z",
                "updated_at": "2026-12-14T09:00:00Z",
                "html_url": f"https://github.com/{GRANTED_REPO}/pull/117",
            },
        ],
    }

    pr_files = {
        (GRANTED_REPO.lower(), 118): [
            {
                "filename": "connectors/github.py",
                "status": "added",
                "additions": 400,
                "deletions": 0,
                "changes": 400,
                "patch": "@@ -0,0 +1,3 @@\n+# owner@example.com\n+def live():\n+    pass",
                "raw_url": f"https://github.com/{GRANTED_REPO}/raw/{SHA_FEAT}/connectors/github.py",
                "blob_url": f"https://github.com/{GRANTED_REPO}/blob/{SHA_FEAT}/connectors/github.py",
                "contents_url": f"https://api.github.com/repos/{GRANTED_REPO}/contents/connectors/github.py",
            },
            {
                "filename": "connectors/linear.py",
                "previous_filename": "connectors/linear_old.py",
                "status": "renamed",
                "additions": 20,
                "deletions": 12,
                "changes": 32,
                "patch": "@@ -1,2 +1,2 @@\n-scheme='Bearer'\n+scheme=''",
            },
        ],
        (GRANTED_REPO.lower(), 117): [
            {
                "filename": "assets/image.png",
                "status": "modified",
                "additions": 0,
                "deletions": 0,
                "changes": 0,
            },
        ],
    }

    pr_reviews = {
        (GRANTED_REPO.lower(), 118): [
            {"id": 1, "user": _user("reviewer1"), "state": "CHANGES_REQUESTED"},
            {"id": 2, "user": _user("reviewer1"), "state": "APPROVED"},
            {"id": 3, "user": _user("reviewer2"), "state": "COMMENTED"},
        ],
        (GRANTED_REPO.lower(), 117): [],
    }

    comments_25 = [
        {
            "id": 500 + i,
            "user": _user("alex" if i % 2 == 0 else "reviewer1"),
            "created_at": f"2026-12-14T00:{i:02d}:00Z",
            "updated_at": f"2026-12-14T00:{i:02d}:00Z",
            "body": (
                f"Comment #{i} with email{i}@example.com and "
                f"https://avatars.githubusercontent.com/u/{i}"
            ),
        }
        for i in range(1, 26)
    ]
    comments_25[-1]["body"] = "Final comment: " + ("c" * (MAX_TEXT + 80))

    comments_125 = [
        {
            "id": 1000 + i,
            "user": _user("alex"),
            "created_at": f"2026-12-14T{i // 60:02d}:{i % 60:02d}:00Z",
            "updated_at": f"2026-12-14T{i // 60:02d}:{i % 60:02d}:00Z",
            "body": f"Paged comment #{i}",
        }
        for i in range(1, 126)
    ]

    issues = {
        GRANTED_REPO.lower(): [
            {
                "number": 118,
                "title": "PR that also appears in /issues",
                "body": "PR body",
                "state": "open",
                "user": _user("alex"),
                "labels": [{"name": "pr"}],
                "assignees": [],
                "comments": 0,
                "pull_request": {
                    "url": f"https://api.github.com/repos/{GRANTED_REPO}/pulls/118",
                    "diff_url": f"https://github.com/{GRANTED_REPO}/pull/118.diff",
                },
                "repository_url": f"https://api.github.com/repos/{GRANTED_REPO}",
                "created_at": "2026-12-14T18:00:00Z",
                "updated_at": "2026-12-15T00:30:00Z",
                "html_url": f"https://github.com/{GRANTED_REPO}/pull/118",
            },
            {
                "number": 42,
                "title": "Make gateway live by 18 Dec",
                "body": (
                    "Details with _alex@example.com_ and "
                    "https://github.com/acme/gateway/releases/download/v1/bin.tgz "
                    + ("b" * (MAX_TEXT + 60))
                ),
                "state": "open",
                "user": _user("alex"),
                "labels": [{"name": "gateway"}, {"name": "p0"}],
                "assignees": [_user("alex"), _user("reviewer1")],
                "comments": 25,
                "repository_url": f"https://api.github.com/repos/{GRANTED_REPO}",
                "created_at": "2026-12-14T10:00:00Z",
                "updated_at": "2026-12-15T00:20:00Z",
                "html_url": f"https://github.com/{GRANTED_REPO}/issues/42",
            },
            {
                "number": 43,
                "title": "Busy discussion issue",
                "body": "Over 100 comments.",
                "state": "open",
                "user": _user("reviewer1"),
                "labels": [],
                "assignees": [],
                "comments": 125,
                "repository_url": f"https://api.github.com/repos/{GRANTED_REPO}",
                "created_at": "2026-12-14T08:00:00Z",
                "updated_at": "2026-12-14T23:00:00Z",
                "html_url": f"https://github.com/{GRANTED_REPO}/issues/43",
            },
            {
                "number": 10,
                "title": "Closed issue with zero comments",
                "body": "Done.",
                "state": "closed",
                "user": _user("alex"),
                "labels": [],
                "assignees": [],
                "comments": 0,
                "repository_url": f"https://api.github.com/repos/{GRANTED_REPO}",
                "created_at": "2026-12-12T08:00:00Z",
                "updated_at": "2026-12-13T08:00:00Z",
                "html_url": f"https://github.com/{GRANTED_REPO}/issues/10",
            },
        ],
    }

    issue_comments = {
        (GRANTED_REPO.lower(), 42): comments_25,
        (GRANTED_REPO.lower(), 43): comments_125,
        (GRANTED_REPO.lower(), 10): [],
    }

    commits = {
        (GRANTED_REPO.lower(), None): [
            {
                "sha": SHA_MAIN,
                "html_url": f"https://github.com/{GRANTED_REPO}/commit/{SHA_MAIN}",
                "author": _user("alex"),
                "commit": {
                    "message": "Ship gateway core\n\nSigned-off-by: alex@example.com",
                    "author": {
                        "name": "Alex",
                        "email": "alex@example.com",
                        "date": "2026-12-15T00:00:00Z",
                    },
                },
            },
            {
                "sha": SHA_PREV,
                "html_url": f"https://github.com/{GRANTED_REPO}/commit/{SHA_PREV}",
                "author": None,
                "commit": {
                    "message": "Initial scaffold",
                    "author": {
                        "name": "unlinked@example.com",
                        "email": "unlinked@example.com",
                        "date": "2026-12-14T12:00:00Z",
                    },
                },
            },
        ],
        (GRANTED_REPO.lower(), "feat/github"): [
            {
                "sha": SHA_FEAT,
                "html_url": f"https://github.com/{GRANTED_REPO}/commit/{SHA_FEAT}",
                "author": None,
                "commit": {
                    "message": "Add github connector",
                    "author": {
                        "name": "Builder L1",
                        "email": "builder@example.com",
                        "date": "2026-12-15T01:00:00Z",
                    },
                },
            },
        ],
    }

    checks = {
        (GRANTED_REPO.lower(), "feat/github"): (
            {
                "total_count": 2,
                "check_runs": [
                    {
                        "id": 1,
                        "name": "unit-tests",
                        "head_sha": SHA_FEAT,
                        "status": "completed",
                        "conclusion": "success",
                        "started_at": "2026-12-15T00:50:00Z",
                        "completed_at": "2026-12-15T00:52:00Z",
                        "html_url": f"https://github.com/{GRANTED_REPO}/runs/1",
                        "details_url": "https://ci.internal.example/secret-token-url",
                    },
                    {
                        "id": 2,
                        "name": "ruff",
                        "head_sha": SHA_FEAT,
                        "status": "completed",
                        "conclusion": "success",
                        "started_at": "2026-12-15T00:50:00Z",
                        "completed_at": "2026-12-15T00:51:00Z",
                        "html_url": f"https://github.com/{GRANTED_REPO}/runs/2",
                    },
                ],
            },
            {
                "state": "success",
                "sha": SHA_FEAT,
                "total_count": 1,
                "repository": {"full_name": GRANTED_REPO},
                "statuses": [
                    {
                        "context": "gitleaks",
                        "state": "success",
                        "description": "Clean scan for dev@example.com",
                        "target_url": "https://ci.internal.example/build/99",
                        "updated_at": "2026-12-15T00:52:30Z",
                    }
                ],
            },
        ),
        (GRANTED_REPO.lower(), SHA_MAIN): (
            {"total_count": 0, "check_runs": []},
            {
                "state": "pending",
                "sha": SHA_MAIN,
                "total_count": 0,
                "repository": {"full_name": GRANTED_REPO},
                "statuses": [],
            },
        ),
    }

    return {
        "repos": repos,
        "files": files,
        "prs": prs,
        "pr_files": pr_files,
        "pr_reviews": pr_reviews,
        "issues": issues,
        "issue_comments": issue_comments,
        "commits": commits,
        "checks": checks,
    }


class GitHubFake:
    """In-process fake GitHub REST API v3 handler for `connectors.base.FakeTransport`."""

    def __init__(self, *, state=None, scripted=None):
        data = default_state() if state is None else state
        self.repos = dict(data["repos"])
        self.files = dict(data["files"])
        self.prs = dict(data["prs"])
        self.pr_files = dict(data["pr_files"])
        self.pr_reviews = dict(data["pr_reviews"])
        self.issues = dict(data["issues"])
        self.issue_comments = dict(data["issue_comments"])
        self.commits = dict(data["commits"])
        self.checks = dict(data["checks"])
        self.scripted = list(scripted or [])
        self.calls = []

    def queue_response(self, status: int, payload):
        """Force the next request to return `(status, payload)`."""
        self.scripted.append((status, payload))

    @staticmethod
    def _paginate(items: list, query: dict) -> list:
        per_page = int(query.get("per_page", 30))
        page = int(query.get("page", 1))
        start = (page - 1) * per_page
        return items[start : start + per_page]

    def __call__(self, method, path, query, body):
        self.calls.append((method, path, dict(query or {})))
        if self.scripted:
            return self.scripted.pop(0)
        if method != "GET":
            return 405, {"message": "Method Not Allowed"}

        if path == "/user/repos":
            all_repos = sorted(
                self.repos.values(),
                key=lambda item: item.get("updated_at", ""),
                reverse=True,
            )
            return 200, self._paginate(all_repos, query)

        match = _REPO_RE.fullmatch(path)
        if match is None:
            return 404, {"message": "Not Found"}
        owner, name, tail = match.group(1), match.group(2), match.group(3)
        repo_key = f"{owner}/{name}".lower()
        if repo_key not in self.repos:
            return 404, {"message": "Not Found"}

        if not tail:
            return 200, self.repos[repo_key]

        if tail.startswith("contents/"):
            raw_path = urllib.parse.unquote(tail.removeprefix("contents/"))
            ref = query.get("ref")
            item = self.files.get((repo_key, raw_path, ref))
            if item is None and ref is None:
                return 404, {"message": "Not Found"}
            if item is None:
                return 404, {"message": "Not Found"}
            return 200, item

        if tail == "pulls":
            state_filter = query.get("state", "open")
            items = [
                pr
                for pr in self.prs.get(repo_key, [])
                if state_filter == "all" or pr["state"] == state_filter
            ]
            return 200, self._paginate(items, query)

        pr_match = re.fullmatch(r"pulls/(\d+)(?:/(files|reviews))?", tail)
        if pr_match:
            num = int(pr_match.group(1))
            sub = pr_match.group(2)
            pr = next((item for item in self.prs.get(repo_key, []) if item["number"] == num), None)
            if pr is None:
                return 404, {"message": "Not Found"}
            if sub is None:
                return 200, pr
            if sub == "files":
                return 200, self._paginate(self.pr_files.get((repo_key, num), []), query)
            if sub == "reviews":
                return 200, self._paginate(self.pr_reviews.get((repo_key, num), []), query)

        if tail == "issues":
            state_filter = query.get("state", "open")
            items = [
                issue
                for issue in self.issues.get(repo_key, [])
                if state_filter == "all" or issue["state"] == state_filter
            ]
            return 200, self._paginate(items, query)

        issue_match = re.fullmatch(r"issues/(\d+)(?:/(comments))?", tail)
        if issue_match:
            num = int(issue_match.group(1))
            sub = issue_match.group(2)
            issue = next(
                (item for item in self.issues.get(repo_key, []) if item["number"] == num), None
            )
            if issue is None:
                return 404, {"message": "Not Found"}
            if sub is None:
                return 200, issue
            return 200, self._paginate(self.issue_comments.get((repo_key, num), []), query)

        if tail == "commits":
            ref = query.get("sha")
            items = self.commits.get((repo_key, ref))
            if items is None:
                return 404, {"message": "Not Found"}
            return 200, self._paginate(items, query)

        check_match = re.fullmatch(r"commits/([^/]+)/(check-runs|status)", tail)
        if check_match:
            ref = urllib.parse.unquote(check_match.group(1))
            kind = check_match.group(2)
            entry = self.checks.get((repo_key, ref))
            if entry is None:
                return 422, {"message": f"No commit found for SHA: {ref}"}
            return 200, entry[0] if kind == "check-runs" else entry[1]

        return 404, {"message": "Not Found"}
