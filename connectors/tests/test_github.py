"""Unit tests for the read-only GitHub REST API v3 connector (`connectors/github.py`).

Inferred · Gateway builder L1, 15 Dec 2026. Runs in-process against `GitHubFake`
and an in-process stub HTTP opener. Never touches the network or real credentials.
All test markers follow builder rule 8 (`TFW_PLANTED_*`).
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
from connectors.fakes.github_fake import (
    DEFAULT_OWNER,
    FOREIGN_REPO,
    GRANTED_REPO,
    SECOND_GRANTED_REPO,
    SHA_FEAT,
    SHA_MAIN,
    UNGRANTED_REPO,
    GitHubFake,
)
from connectors.github import (
    API_VERSION,
    BASE_URL,
    DEFAULT_TIMEOUT,
    MAX_DIFF_PAGES,
    MAX_ISSUE_PAGES,
    MAX_LABELS,
    MAX_REPO_PAGES,
    MAX_SHORT_TEXT,
    RATE_LIMITED_MESSAGE,
    SECRET_ENV,
    USER_AGENT,
    GitHubConnector,
    _safe_github_url,
    _sanitize_text,
)

_EMAIL_RE = re.compile(
    r"[A-Za-z0-9._%+-]{1,64}(?:@|%40|%2540|\uff20)[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24}(?![A-Za-z])",
    re.IGNORECASE,
)

PLANTED_GH = "TFW_PLANTED_GH_1"
ALL_OPS = frozenset(
    {
        "github_repos_list",
        "github_repo_read",
        "github_file_read",
        "github_prs_list",
        "github_pr_read",
        "github_pr_diff_read",
        "github_issues_list",
        "github_issue_read",
        "github_commits_list",
        "github_checks_read",
    }
)


def _gh_grant(
    *,
    principal="alex",
    provider="github",
    workspace=DEFAULT_OWNER,
    resources=frozenset({GRANTED_REPO, SECOND_GRANTED_REPO}),
):
    return Grant(
        principal=principal,
        provider=provider,
        workspace=workspace,
        resources=resources,
    )


class GitHubConnectorTests(unittest.TestCase):
    def setUp(self):
        self.fake = GitHubFake()
        self.transport = FakeTransport(self.fake)
        self.connector = GitHubConnector(self.transport)
        self.grant = _gh_grant()

    def test_operations_are_read_only_strict_and_cli_mapped(self):
        from core.command import ToolCommandRegistry
        from core.mcp import FORBIDDEN_ARG_KEYS

        ops = self.connector.operations()
        self.assertEqual(set(ops), ALL_OPS)
        tools = []
        for op in ops.values():
            self.assertFalse(op.effect)
            self.assertEqual(op.input_schema["type"], "object")
            props = set(op.input_schema.get("properties", {}))
            self.assertTrue(props.isdisjoint(FORBIDDEN_ARG_KEYS))
            tools.append(
                {
                    "name": op.name,
                    "description": op.description,
                    "inputSchema": op.input_schema,
                }
            )

        registry = ToolCommandRegistry(tools)
        routes = {
            route.tool_name: route.display_command for route in registry.routes_for_group("github")
        }
        self.assertEqual(
            routes,
            {
                "github_repos_list": "tfw github repos list",
                "github_repo_read": "tfw github repo read",
                "github_file_read": "tfw github file read",
                "github_prs_list": "tfw github prs list",
                "github_pr_read": "tfw github pr read",
                "github_pr_diff_read": "tfw github pr-diff read",
                "github_issues_list": "tfw github issues list",
                "github_issue_read": "tfw github issue read",
                "github_commits_list": "tfw github commits list",
                "github_checks_read": "tfw github checks read",
            },
        )

    def test_extra_or_malformed_arguments_raise_invalid_without_network(self):
        bad_calls = [
            ("github_repos_list", {"limit": 0}),
            ("github_repos_list", {"limit": 101}),
            ("github_repos_list", {"limit": True}),
            ("github_repos_list", {"extra": 1}),
            ("github_repo_read", {}),
            ("github_repo_read", {"repo": ""}),
            ("github_repo_read", {"repo": "acme/.."}),
            ("github_repo_read", {"repo": "acme/a..b"}),
            ("github_repo_read", {"repo": "acme/a/b"}),
            ("github_repo_read", {"repo": "acme/gateway", "extra": 1}),
            ("github_repo_read", {"repo": "acme/gateway\n"}),
            ("github_file_read", {"repo": GRANTED_REPO}),
            ("github_file_read", {"repo": GRANTED_REPO, "path": ""}),
            ("github_file_read", {"repo": GRANTED_REPO, "path": "/etc/passwd"}),
            ("github_file_read", {"repo": GRANTED_REPO, "path": "../secret"}),
            ("github_file_read", {"repo": GRANTED_REPO, "path": "a/../../b"}),
            ("github_file_read", {"repo": GRANTED_REPO, "path": "a//b"}),
            ("github_file_read", {"repo": GRANTED_REPO, "path": "a/./b"}),
            ("github_file_read", {"repo": GRANTED_REPO, "path": "a?x=1"}),
            ("github_file_read", {"repo": GRANTED_REPO, "path": "a#frag"}),
            ("github_file_read", {"repo": GRANTED_REPO, "path": "a%2fb"}),
            ("github_file_read", {"repo": GRANTED_REPO, "path": "a\\b"}),
            ("github_file_read", {"repo": GRANTED_REPO, "path": "README.md", "ref": ""}),
            ("github_file_read", {"repo": GRANTED_REPO, "path": "README.md", "ref": "a..b"}),
            ("github_file_read", {"repo": GRANTED_REPO, "path": "README.md", "ref": "-bad"}),
            ("github_file_read", {"repo": GRANTED_REPO, "path": "README.md", "ref": "main@{0}"}),
            ("github_file_read", {"repo": GRANTED_REPO, "path": "README.md", "ref": "bad ref"}),
            ("github_file_read", {"repo": GRANTED_REPO, "path": "README.md", "ref": "a.lock"}),
            ("github_prs_list", {"repo": GRANTED_REPO, "state": "merged"}),
            ("github_prs_list", {"repo": GRANTED_REPO, "limit": 0}),
            ("github_prs_list", {"repo": GRANTED_REPO, "limit": 101}),
            ("github_prs_list", {"repo": GRANTED_REPO, "limit": False}),
            ("github_pr_read", {"repo": GRANTED_REPO}),
            ("github_pr_read", {"repo": GRANTED_REPO, "number": 0}),
            ("github_pr_read", {"repo": GRANTED_REPO, "number": True}),
            ("github_pr_read", {"repo": GRANTED_REPO, "number": "118"}),
            ("github_pr_diff_read", {"repo": GRANTED_REPO, "number": -1}),
            ("github_issues_list", {"repo": GRANTED_REPO, "state": "invalid"}),
            ("github_issue_read", {"repo": GRANTED_REPO, "number": 0}),
            ("github_commits_list", {"repo": GRANTED_REPO, "ref": "bad..ref"}),
            ("github_commits_list", {"repo": GRANTED_REPO, "limit": 101}),
            ("github_checks_read", {"repo": GRANTED_REPO}),
            ("github_checks_read", {"repo": GRANTED_REPO, "ref": "main?x=1"}),
            ("github_checks_read", {"repo": GRANTED_REPO, "ref": "/main"}),
        ]
        for op_name, args in bad_calls:
            with self.subTest(op=op_name, args=args), self.assertRaises(Invalid):
                self.connector.call(self.grant, op_name, args)
        self.assertEqual(self.transport.requests, [])

    def test_grant_boundaries_and_missing_resources_deny_identically(self):
        # Wrong provider, wrong workspace, empty resources, or resources outside workspace.
        bad_grants = [
            _gh_grant(provider="linear"),
            _gh_grant(workspace=""),
            _gh_grant(workspace="bad--owner"),
            _gh_grant(resources=frozenset()),
            _gh_grant(workspace=DEFAULT_OWNER, resources=frozenset({FOREIGN_REPO})),
        ]
        for bad_grant in bad_grants:
            with self.subTest(grant=bad_grant), self.assertRaises(Denied) as ctx:
                self.connector.call(bad_grant, "github_repos_list", {})
            self.assertEqual(ctx.exception.args, ())
            self.assertEqual(str(ctx.exception), "")

        # Unknown / write operation is Denied.
        with self.assertRaises(Denied) as write_ctx:
            self.connector.call(self.grant, "github_issue_create", {"repo": GRANTED_REPO})
        self.assertEqual(write_ctx.exception.args, ())

        # Ungranted repos in same org and foreign org deny locally with zero network calls.
        local_denials = [
            ("github_repo_read", {"repo": UNGRANTED_REPO}),
            ("github_repo_read", {"repo": FOREIGN_REPO}),
            ("github_repo_read", {"repo": "secrets-ops"}),
            ("github_file_read", {"repo": UNGRANTED_REPO, "path": "README.md"}),
            ("github_prs_list", {"repo": UNGRANTED_REPO}),
            ("github_pr_read", {"repo": UNGRANTED_REPO, "number": 1}),
            ("github_pr_diff_read", {"repo": UNGRANTED_REPO, "number": 1}),
            ("github_issues_list", {"repo": UNGRANTED_REPO}),
            ("github_issue_read", {"repo": UNGRANTED_REPO, "number": 1}),
            ("github_commits_list", {"repo": UNGRANTED_REPO}),
            ("github_checks_read", {"repo": UNGRANTED_REPO, "ref": "main"}),
        ]
        for op_name, args in local_denials:
            with self.subTest(local_deny=op_name, args=args), self.assertRaises(Denied) as ctx:
                self.connector.call(self.grant, op_name, args)
            self.assertIs(type(ctx.exception), Denied)
            self.assertEqual(ctx.exception.args, ())
            self.assertEqual(str(ctx.exception), "")
        self.assertEqual(self.transport.requests, [])

        # Missing resources inside a granted repo raise the exact same bare Denied().
        missing_calls = [
            ("github_file_read", {"repo": GRANTED_REPO, "path": "does-not-exist.md"}),
            ("github_pr_read", {"repo": GRANTED_REPO, "number": 9999}),
            ("github_pr_diff_read", {"repo": GRANTED_REPO, "number": 9999}),
            ("github_issue_read", {"repo": GRANTED_REPO, "number": 9999}),
            ("github_commits_list", {"repo": GRANTED_REPO, "ref": "missing-branch"}),
            ("github_checks_read", {"repo": GRANTED_REPO, "ref": "missing-ref"}),
        ]
        for op_name, args in missing_calls:
            with self.subTest(missing=op_name, args=args), self.assertRaises(Denied) as ctx:
                self.connector.call(self.grant, op_name, args)
            self.assertIs(type(ctx.exception), Denied)
            self.assertEqual(ctx.exception.args, ())
            self.assertEqual(str(ctx.exception), "")

    def test_repos_list_filters_to_grant_and_bounds_pagination(self):
        res = self.connector.call(self.grant, "github_repos_list", {})
        self.assertEqual(res["returned"], 2)
        self.assertFalse(res["truncated"])
        self.assertEqual(
            [r["full_name"] for r in res["repos"]], [GRANTED_REPO, SECOND_GRANTED_REPO]
        )

        # Limit < granted count sets truncated=True.
        limited = self.connector.call(self.grant, "github_repos_list", {"limit": 1})
        self.assertEqual(limited["returned"], 1)
        self.assertTrue(limited["truncated"])
        self.assertEqual(limited["repos"][0]["full_name"], GRANTED_REPO)

        # Bounded pagination: even if GitHub keeps sending full pages of other repos, stop at MAX_REPO_PAGES.
        noise_page = [
            {
                "name": f"other-{i}",
                "full_name": f"other-org/other-{i}",
                "owner": {"login": "other-org"},
            }
            for i in range(100)
        ]
        fake_many = GitHubFake()
        for _ in range(MAX_REPO_PAGES + 2):
            fake_many.queue_response(200, noise_page)
        conn_many = GitHubConnector(FakeTransport(fake_many))
        paged = conn_many.call(self.grant, "github_repos_list", {})
        self.assertEqual(paged["repos"], [])
        self.assertTrue(paged["truncated"])
        self.assertEqual(len(fake_many.calls), MAX_REPO_PAGES)

    def test_repo_read_supports_case_insensitive_and_bare_repo_and_rejects_spoof(self):
        res = self.connector.call(
            self.grant, "github_repo_read", {"repo": "Acme/Gateway"}
        )
        self.assertEqual(res["full_name"], GRANTED_REPO)
        self.assertEqual(res["name"], "gateway")
        self.assertEqual(res["default_branch"], "main")
        self.assertTrue(res["private"])
        self.assertFalse(res["archived"])
        self.assertFalse(res["fork"])
        self.assertEqual(res["language"], "Python")
        self.assertEqual(res["topics"], ["gateway", "python"])
        self.assertEqual(res["open_issues_count"], 3)
        self.assertEqual(res["html_url"], f"https://github.com/{GRANTED_REPO}")

        # Bare repo name resolves against grant.workspace.
        bare = self.connector.call(self.grant, "github_repo_read", {"repo": "docs"})
        self.assertEqual(bare["full_name"], SECOND_GRANTED_REPO)

        # Provider returning a renamed/transferred repo outside the requested grant raises Denied.
        self.fake.queue_response(
            200,
            {
                "name": "secrets-ops",
                "full_name": UNGRANTED_REPO,
                "owner": {"login": DEFAULT_OWNER},
            },
        )
        with self.assertRaises(Denied):
            self.connector.call(self.grant, "github_repo_read", {"repo": GRANTED_REPO})

    def test_file_read_decodes_base64_refs_clipping_binary_oversize_and_directory(self):
        readme = self.connector.call(
            self.grant,
            "github_file_read",
            {"repo": GRANTED_REPO, "path": "README.md"},
        )
        self.assertEqual(readme["repo"], GRANTED_REPO)
        self.assertEqual(readme["path"], "README.md")
        self.assertIsNone(readme["ref"])
        self.assertEqual(readme["sha"], SHA_MAIN)
        self.assertFalse(readme["truncated"])
        self.assertFalse(readme["binary"])
        self.assertIn("# Gateway", readme["content"])
        self.assertNotIn("alex@example.com", readme["content"])
        self.assertNotIn("avatars.githubusercontent.com", readme["content"])
        self.assertNotIn("download_url", readme)
        self.assertNotIn("TFW_PLANTED_DL_1", json.dumps(readme))

        # Ref parameter is forwarded as query param.
        ref_file = self.connector.call(
            self.grant,
            "github_file_read",
            {"repo": GRANTED_REPO, "path": "README.md", "ref": "feat/github"},
        )
        self.assertEqual(ref_file["ref"], "feat/github")
        self.assertEqual(ref_file["sha"], SHA_FEAT)
        self.assertEqual(ref_file["content"], "# Gateway (feat/github)\n")
        self.assertEqual(
            self.fake.calls[-1],
            ("GET", f"/repos/{GRANTED_REPO}/contents/README.md", {"ref": "feat/github"}),
        )

        # Long text file is sanitized and clipped.
        long_file = self.connector.call(
            self.grant,
            "github_file_read",
            {"repo": GRANTED_REPO, "path": "docs/long.txt"},
        )
        self.assertTrue(long_file["truncated"])
        self.assertTrue(long_file["content"].endswith("\n[truncated]"))
        self.assertEqual(len(long_file["content"]), MAX_TEXT + len("\n[truncated]"))
        self.assertNotIn("dev@example.com", long_file["content"])
        self.assertNotIn("raw.githubusercontent.com", long_file["content"])

        # Binary file returns binary=True, content="".
        binary_file = self.connector.call(
            self.grant,
            "github_file_read",
            {"repo": GRANTED_REPO, "path": "assets/logo.bin"},
        )
        self.assertTrue(binary_file["binary"])
        self.assertEqual(binary_file["content"], "")

        # >1 MB file (encoding="none") returns truncated=True without fetching download_url.
        huge_file = self.connector.call(
            self.grant,
            "github_file_read",
            {"repo": GRANTED_REPO, "path": "blobs/huge.txt"},
        )
        self.assertTrue(huge_file["truncated"])
        self.assertEqual(huge_file["content"], "")
        self.assertEqual(huge_file["size"], 2_500_000)

        # Directory path raises Invalid.
        with self.assertRaises(Invalid):
            self.connector.call(
                self.grant,
                "github_file_read",
                {"repo": GRANTED_REPO, "path": "connectors"},
            )

    def test_prs_list_and_pr_read_and_review_decisions(self):
        listed = self.connector.call(self.grant, "github_prs_list", {"repo": GRANTED_REPO})
        self.assertEqual(listed["state"], "open")
        self.assertEqual(listed["returned"], 1)
        self.assertFalse(listed["truncated"])
        self.assertEqual(listed["prs"][0]["number"], 118)
        self.assertEqual(listed["prs"][0]["author"], "alex")

        all_prs = self.connector.call(
            self.grant,
            "github_prs_list",
            {"repo": GRANTED_REPO, "state": "all", "limit": 1},
        )
        self.assertEqual(all_prs["returned"], 1)
        self.assertTrue(all_prs["truncated"])

        all_two = self.connector.call(
            self.grant,
            "github_prs_list",
            {"repo": GRANTED_REPO, "state": "all", "limit": 5},
        )
        self.assertEqual([p["author"] for p in all_two["prs"]], ["alex", "dependabot[bot]"])

        # PR read: title, clipped body, state, author, base/head, mergeable, review_decision, files.
        pr = self.connector.call(
            self.grant,
            "github_pr_read",
            {"repo": GRANTED_REPO, "number": 118},
        )
        self.assertEqual(pr["number"], 118)
        self.assertEqual(pr["state"], "open")
        self.assertEqual(pr["author"], "alex")
        self.assertEqual(pr["base"], {"ref": "main", "sha": SHA_MAIN})
        self.assertEqual(pr["head"], {"ref": "feat/github", "sha": SHA_FEAT})
        self.assertTrue(pr["mergeable"])
        self.assertEqual(pr["mergeable_state"], "clean")
        self.assertEqual(pr["review_decision"], "APPROVED")
        self.assertEqual(pr["changed_files"], ["connectors/github.py", "connectors/linear.py"])
        self.assertEqual(pr["changed_files_count"], 2)
        self.assertFalse(pr["changed_files_truncated"])
        self.assertTrue(pr["body"].endswith("\n[truncated]"))
        self.assertEqual(len(pr["body"]), MAX_TEXT + len("\n[truncated]"))

        # Review decision edge cases: CHANGES_REQUESTED overrides APPROVED; DISMISSED clears it.
        self.fake.pr_reviews[(GRANTED_REPO.lower(), 118)] = [
            {"user": {"login": "alice"}, "state": "APPROVED"},
            {"user": {"login": "bob"}, "state": "CHANGES_REQUESTED"},
            {"user": {"login": "bob"}, "state": "COMMENTED"},
        ]
        pr_changes = self.connector.call(
            self.grant, "github_pr_read", {"repo": GRANTED_REPO, "number": 118}
        )
        self.assertEqual(pr_changes["review_decision"], "CHANGES_REQUESTED")

        self.fake.pr_reviews[(GRANTED_REPO.lower(), 118)] = [
            {"user": {"login": "bob"}, "state": "CHANGES_REQUESTED"},
            {"user": {"login": "bob"}, "state": "DISMISSED"},
        ]
        pr_dismissed = self.connector.call(
            self.grant, "github_pr_read", {"repo": GRANTED_REPO, "number": 118}
        )
        self.assertIsNone(pr_dismissed["review_decision"])

    def test_pr_diff_read_clips_sanitizes_handles_binary_and_bounds_pages(self):
        diff_res = self.connector.call(
            self.grant,
            "github_pr_diff_read",
            {"repo": GRANTED_REPO, "number": 118},
        )
        self.assertEqual(diff_res["number"], 118)
        self.assertFalse(diff_res["truncated"])
        self.assertEqual(diff_res["files_included"], 2)
        self.assertIn("diff --git a/connectors/github.py b/connectors/github.py", diff_res["diff"])
        self.assertIn(
            "diff --git a/connectors/linear_old.py b/connectors/linear.py", diff_res["diff"]
        )
        self.assertNotIn("owner@example.com", diff_res["diff"])

        # Binary file without patch sets truncated=True.
        bin_diff = self.connector.call(
            self.grant,
            "github_pr_diff_read",
            {"repo": GRANTED_REPO, "number": 117},
        )
        self.assertTrue(bin_diff["truncated"])
        self.assertIn("[patch omitted by GitHub", bin_diff["diff"])

        # Oversized diff clips to MAX_TEXT and stops fetching extra pages.
        big_page = [
            {"filename": f"f{i}.py", "status": "modified", "patch": "+" + ("x" * 2000)}
            for i in range(100)
        ]
        fake_big = GitHubFake()
        for _ in range(MAX_DIFF_PAGES + 1):
            fake_big.queue_response(200, big_page)
        conn_big = GitHubConnector(FakeTransport(fake_big))
        clipped = conn_big.call(
            self.grant, "github_pr_diff_read", {"repo": GRANTED_REPO, "number": 118}
        )
        self.assertTrue(clipped["truncated"])
        self.assertTrue(clipped["diff"].endswith("\n[truncated]"))
        self.assertEqual(len(clipped["diff"]), MAX_TEXT + len("\n[truncated]"))
        self.assertEqual(len(fake_big.calls), 1)

        # Many tiny files across pages stop at MAX_DIFF_PAGES.
        tiny_page = [
            {"filename": f"t{i}.py", "status": "modified", "patch": "+a"} for i in range(100)
        ]
        fake_pages = GitHubFake()
        for _ in range(MAX_DIFF_PAGES + 2):
            fake_pages.queue_response(200, tiny_page)
        conn_pages = GitHubConnector(FakeTransport(fake_pages))
        bounded = conn_pages.call(
            self.grant, "github_pr_diff_read", {"repo": GRANTED_REPO, "number": 118}
        )
        self.assertTrue(bounded["truncated"])
        self.assertEqual(len(fake_pages.calls), MAX_DIFF_PAGES)

    def test_issues_list_filters_prs_and_bounds_pages(self):
        res = self.connector.call(self.grant, "github_issues_list", {"repo": GRANTED_REPO})
        self.assertEqual(res["state"], "open")
        # PR #118 in /issues MUST be filtered out.
        self.assertEqual([i["number"] for i in res["issues"]], [42, 43])
        self.assertEqual(res["returned"], 2)
        self.assertFalse(res["truncated"])
        self.assertEqual(res["issues"][0]["labels"], ["gateway", "p0"])
        self.assertEqual(res["issues"][0]["assignees"], ["alex", "reviewer1"])

        # All PRs on every page -> stops at MAX_ISSUE_PAGES with truncated=True.
        pr_only_page = [
            {
                "number": i + 1,
                "title": "PR",
                "state": "open",
                "pull_request": {"url": "https://api.github.com/repos/x/y/pulls/1"},
            }
            for i in range(100)
        ]
        fake_prs = GitHubFake()
        for _ in range(MAX_ISSUE_PAGES + 1):
            fake_prs.queue_response(200, pr_only_page)
        conn_prs = GitHubConnector(FakeTransport(fake_prs))
        bounded = conn_prs.call(self.grant, "github_issues_list", {"repo": GRANTED_REPO})
        self.assertEqual(bounded["issues"], [])
        self.assertTrue(bounded["truncated"])
        self.assertEqual(len(fake_prs.calls), MAX_ISSUE_PAGES)

    def test_issue_read_returns_last_20_comments_including_multi_page_and_zero_comments(self):
        # 25 comments -> 1 comments call, exact last 20 (#6..#25) in chronological order.
        issue42 = self.connector.call(
            self.grant, "github_issue_read", {"repo": GRANTED_REPO, "number": 42}
        )
        self.assertEqual(issue42["number"], 42)
        self.assertEqual(issue42["comments_count"], 25)
        self.assertEqual(len(issue42["comments"]), 20)
        self.assertEqual(issue42["comments"][0]["id"], 506)
        self.assertEqual(issue42["comments"][-1]["id"], 525)
        self.assertTrue(issue42["comments"][-1]["body"].endswith("\n[truncated]"))
        self.assertTrue(issue42["body"].endswith("\n[truncated]"))

        # 125 comments -> jumps directly to page 2 (only 25 items -> 1 call!) and returns #106..#125.
        before = len(self.fake.calls)
        issue43 = self.connector.call(
            self.grant, "github_issue_read", {"repo": GRANTED_REPO, "number": 43}
        )
        self.assertEqual(len(issue43["comments"]), 20)
        self.assertEqual([c["id"] for c in issue43["comments"]], list(range(1106, 1126)))
        self.assertEqual(len(self.fake.calls) - before, 2)  # issue + page 2 only

        # 105 comments -> page 2 has only 5 items, so connector also fetches page 1 and returns #86..#105.
        self.fake.issues[GRANTED_REPO.lower()][2]["comments"] = 105
        self.fake.issue_comments[(GRANTED_REPO.lower(), 43)] = self.fake.issue_comments[
            (GRANTED_REPO.lower(), 43)
        ][:105]
        before2 = len(self.fake.calls)
        issue43_split = self.connector.call(
            self.grant, "github_issue_read", {"repo": GRANTED_REPO, "number": 43}
        )
        self.assertEqual([c["id"] for c in issue43_split["comments"]], list(range(1086, 1106)))
        self.assertEqual(len(self.fake.calls) - before2, 3)  # issue + page 2 + page 1

        # 0 comments -> skips /comments request completely.
        before3 = len(self.fake.calls)
        issue10 = self.connector.call(
            self.grant, "github_issue_read", {"repo": GRANTED_REPO, "number": 10}
        )
        self.assertEqual(issue10["comments"], [])
        self.assertEqual(len(self.fake.calls) - before3, 1)

        # Transferred issue (repository_url pointing elsewhere) raises Denied.
        self.fake.queue_response(
            200,
            {
                "number": 42,
                "title": "Moved",
                "state": "open",
                "repository_url": f"https://api.github.com/repos/{UNGRANTED_REPO}",
            },
        )
        with self.assertRaises(Denied):
            self.connector.call(
                self.grant, "github_issue_read", {"repo": GRANTED_REPO, "number": 42}
            )

    def test_commits_list_projects_authors_handles_ref_and_empty_repo(self):
        commits = self.connector.call(self.grant, "github_commits_list", {"repo": GRANTED_REPO})
        self.assertEqual(commits["returned"], 2)
        self.assertFalse(commits["truncated"])
        self.assertEqual(commits["commits"][0]["sha"], SHA_MAIN)
        self.assertEqual(commits["commits"][0]["author"], "alex")
        self.assertNotIn("alex@example.com", commits["commits"][0]["message"])
        # Unlinked author whose name is an email address must become None.
        self.assertIsNone(commits["commits"][1]["author"])

        # Ref forwarded as `sha` query param; plain non-email name kept when unlinked.
        branch_commits = self.connector.call(
            self.grant,
            "github_commits_list",
            {"repo": GRANTED_REPO, "ref": "feat/github", "limit": 5},
        )
        self.assertEqual(branch_commits["commits"][0]["sha"], SHA_FEAT)
        self.assertEqual(branch_commits["commits"][0]["author"], "Builder L1")
        self.assertEqual(self.fake.calls[-1][2]["sha"], "feat/github")

        # Empty repo 409 returns empty commits list cleanly.
        self.fake.queue_response(409, {"message": "Git Repository is empty."})
        empty = self.connector.call(self.grant, "github_commits_list", {"repo": GRANTED_REPO})
        self.assertEqual(empty["commits"], [])
        self.assertEqual(empty["returned"], 0)

    def test_checks_read_encodes_slash_ref_rolls_up_states_and_strips_external_urls(self):
        checks = self.connector.call(
            self.grant,
            "github_checks_read",
            {"repo": GRANTED_REPO, "ref": "feat/github"},
        )
        self.assertEqual(checks["sha"], SHA_FEAT)
        self.assertEqual(checks["state"], "success")
        self.assertEqual(checks["commit_status_state"], "success")
        self.assertEqual(checks["check_runs_total"], 2)
        self.assertEqual(checks["statuses_total"], 1)
        self.assertFalse(checks["truncated"])
        self.assertNotIn("ci.internal.example", json.dumps(checks))
        self.assertNotIn("dev@example.com", json.dumps(checks))
        # Verify slash in ref was percent-encoded in both paths.
        self.assertEqual(
            self.fake.calls[-2][1],
            f"/repos/{GRANTED_REPO}/commits/feat%2Fgithub/check-runs",
        )
        self.assertEqual(
            self.fake.calls[-1][1],
            f"/repos/{GRANTED_REPO}/commits/feat%2Fgithub/status",
        )

        # Zero check runs and zero statuses -> state="none".
        none_res = self.connector.call(
            self.grant, "github_checks_read", {"repo": GRANTED_REPO, "ref": SHA_MAIN}
        )
        self.assertEqual(none_res["state"], "none")
        self.assertEqual(none_res["commit_status_state"], "pending")

        # Failing check run overrides passing commit status -> state="failure".
        self.fake.queue_response(
            200,
            {
                "total_count": 1,
                "check_runs": [
                    {
                        "name": "ci",
                        "status": "completed",
                        "conclusion": "failure",
                        "head_sha": SHA_FEAT,
                    }
                ],
            },
        )
        self.fake.queue_response(
            200,
            {"state": "success", "sha": SHA_FEAT, "total_count": 0, "statuses": []},
        )
        fail_res = self.connector.call(
            self.grant, "github_checks_read", {"repo": GRANTED_REPO, "ref": "feat/github"}
        )
        self.assertEqual(fail_res["state"], "failure")

        # In-progress check run -> state="pending".
        self.fake.queue_response(
            200,
            {
                "total_count": 1,
                "check_runs": [
                    {
                        "name": "ci",
                        "status": "in_progress",
                        "conclusion": None,
                        "head_sha": SHA_FEAT,
                    }
                ],
            },
        )
        self.fake.queue_response(
            200,
            {"state": "success", "sha": SHA_FEAT, "total_count": 0, "statuses": []},
        )
        pend_res = self.connector.call(
            self.grant, "github_checks_read", {"repo": GRANTED_REPO, "ref": "feat/github"}
        )
        self.assertEqual(pend_res["state"], "pending")

    def test_rate_limits_and_provider_errors_map_safely(self):
        rate_limit_cases = [
            (429, {"message": "Too Many Requests"}),
            (403, {"message": "API rate limit exceeded for user ID 1."}),
            (403, {"message": "You have exceeded a secondary rate limit."}),
        ]
        for status, payload in rate_limit_cases:
            with self.subTest(rate_limit=(status, payload)):
                self.fake.queue_response(status, payload)
                with self.assertRaises(Unavailable) as ctx:
                    self.connector.call(self.grant, "github_repo_read", {"repo": GRANTED_REPO})
                self.assertEqual(str(ctx.exception), RATE_LIMITED_MESSAGE)

        bare_unavailable_cases = [
            (401, {"message": "Bad credentials"}),
            (403, {"message": "Resource not accessible by personal access token"}),
            (500, {"message": "Internal Server Error"}),
            (502, None),
            (503, {"message": "Service Unavailable"}),
            (200, ["not", "a", "dict"]),
            (200, {"full_name": "not-valid"}),
        ]
        for status, payload in bare_unavailable_cases:
            with self.subTest(fault=(status, payload)):
                self.fake.queue_response(status, payload)
                with self.assertRaises(Unavailable) as ctx:
                    self.connector.call(self.grant, "github_repo_read", {"repo": GRANTED_REPO})
                self.assertEqual(ctx.exception.args, ())

    def test_no_emails_avatar_urls_or_download_urls_across_all_operations_and_linear_regex(self):
        payloads = [
            self.connector.call(self.grant, "github_repos_list", {}),
            self.connector.call(self.grant, "github_repo_read", {"repo": GRANTED_REPO}),
            self.connector.call(
                self.grant, "github_file_read", {"repo": GRANTED_REPO, "path": "README.md"}
            ),
            self.connector.call(self.grant, "github_prs_list", {"repo": GRANTED_REPO}),
            self.connector.call(
                self.grant, "github_pr_read", {"repo": GRANTED_REPO, "number": 118}
            ),
            self.connector.call(
                self.grant, "github_pr_diff_read", {"repo": GRANTED_REPO, "number": 118}
            ),
            self.connector.call(self.grant, "github_issues_list", {"repo": GRANTED_REPO}),
            self.connector.call(
                self.grant, "github_issue_read", {"repo": GRANTED_REPO, "number": 42}
            ),
            self.connector.call(self.grant, "github_commits_list", {"repo": GRANTED_REPO}),
            self.connector.call(
                self.grant, "github_checks_read", {"repo": GRANTED_REPO, "ref": "feat/github"}
            ),
        ]
        for result in payloads:
            serialized = json.dumps(result, allow_nan=False)
            self.assertIsNone(_EMAIL_RE.search(serialized))
            for forbidden in (
                "avatar_url",
                "gravatar_id",
                "download_url",
                "raw_url",
                "avatars.githubusercontent.com",
                "raw.githubusercontent.com",
                "objects.githubusercontent.com",
                "codeload.github.com",
                "user-attachments",
                "releases/download",
                "details_url",
                "target_url",
            ):
                self.assertNotIn(forbidden, serialized.lower())

        # Direct sanitizer & URL guard checks.
        for probe in (
            "owner@example.com",
            "_owner@example.com_",
            "owner%40example.com",
            "owner%2540example.com",
            "owner\uff20example.com",
            "https://avatars.githubusercontent.com/u/1",
            "//raw.githubusercontent.com/org/repo/main/f.txt",
            "https%3A%2F%2Fobjects.githubusercontent.com%2Fblob",
            "https://github.com/org/repo/releases/download/v1/a.zip",
            "https://github.com/org/repo/archive/refs/heads/main.tar.gz",
            "https://github.com/user-attachments/assets/123",
        ):
            scrubbed = _sanitize_text(probe)
            self.assertNotIn("example.com", scrubbed.lower())
            self.assertNotIn("githubusercontent", scrubbed.lower())
            self.assertNotIn("user-attachments", scrubbed.lower())
            self.assertNotIn("releases/download", scrubbed.lower())
            self.assertNotIn("/archive/", scrubbed.lower())

        # Repo genuinely named "raw" is allowed as html_url, while /raw/ file download is blocked.
        self.assertEqual(
            _safe_github_url("https://github.com/acme/raw/blob/main/README.md"),
            "https://github.com/acme/raw/blob/main/README.md",
        )
        self.assertEqual(
            _safe_github_url("https://github.com/acme/gateway/raw/main/README.md"),
            "",
        )
        self.assertEqual(_safe_github_url("https://[github.com/bad"), "")
        self.assertEqual(_safe_github_url("http://github.com/acme/gateway"), "")

        # Hostile oversized labels / timestamps / NaN counts stay bounded and JSON-safe.
        self.fake.queue_response(
            200,
            {
                "number": 42,
                "title": "T" * 500,
                "body": "Body",
                "state": "open",
                "comments": 0,
                "created_at": "bad-date" + ("9" * 5000),
                "labels": [{"name": f"lbl-{i} a@example.com " + ("L" * 300)} for i in range(80)],
                "html_url": "https://[github.com/bad",
            },
        )
        hostile = self.connector.call(
            self.grant, "github_issue_read", {"repo": GRANTED_REPO, "number": 42}
        )
        self.assertEqual(len(hostile["labels"]), MAX_LABELS)
        self.assertLessEqual(len(hostile["title"]), MAX_SHORT_TEXT)
        self.assertIsNone(hostile["created_at"])
        self.assertEqual(hostile["html_url"], "")
        json.dumps(hostile, allow_nan=False)

        # Linear-time bound on 64 KB hostile input.
        start = time.monotonic()
        _sanitize_text("a" * 65_536)
        self.assertLess(time.monotonic() - start, 0.5)

    def test_live_factory_headers_credential_callable_and_redirect_refusal(self):
        self.assertTrue(
            any(
                isinstance(handler, connector_base._RefuseRedirects)
                for handler in connector_base._OPENER.handlers
            )
        )
        cred_calls = []

        def cred_fn():
            cred_calls.append(1)
            return PLANTED_GH

        prior = os.environ.pop(SECRET_ENV, None)
        try:
            conn = GitHubConnector.live(credential=cred_fn)
            self.assertIsInstance(conn, GitHubConnector)
            self.assertIsInstance(conn.transport, HttpTransport)
            self.assertEqual(conn.transport.base_url, BASE_URL)
            self.assertEqual(conn.transport.secret_env, SECRET_ENV)
            self.assertEqual(conn.transport.scheme, "Bearer")
            self.assertEqual(conn.transport.timeout, DEFAULT_TIMEOUT)
            self.assertEqual(conn.transport.headers["X-GitHub-Api-Version"], API_VERSION)
            self.assertEqual(conn.transport.headers["User-Agent"], USER_AGENT)
            self.assertEqual(cred_calls, [])
        finally:
            if prior is not None:
                os.environ[SECRET_ENV] = prior

        captured = {"calls": 0}
        created_responses = []

        class _StubRedirectHTTPSHandler(urllib.request.HTTPSHandler):
            def https_open(self, req):
                captured["calls"] += 1
                captured["url"] = req.full_url
                captured["headers"] = {k.lower(): v for k, v in req.header_items()}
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
        try:
            with mock.patch.object(connector_base, "_OPENER", opener):
                live_conn = GitHubConnector.live(credential=cred_fn)
                with self.assertRaises(Unavailable):
                    live_conn.call(self.grant, "github_repo_read", {"repo": GRANTED_REPO})
        finally:
            for resp in created_responses:
                resp.close()

        self.assertEqual(captured["calls"], 1)
        self.assertEqual(len(cred_calls), 1)
        self.assertEqual(captured["url"], f"{BASE_URL}/repos/{GRANTED_REPO}")
        self.assertEqual(captured["unredirected"]["Authorization"], f"Bearer {PLANTED_GH}")
        self.assertEqual(captured["headers"]["x-github-api-version"], API_VERSION)
        self.assertEqual(captured["headers"]["user-agent"], USER_AGENT)

    def test_fake_transport_records_no_authorization_header(self):
        self.connector.call(self.grant, "github_repos_list", {})
        self.connector.call(self.grant, "github_repo_read", {"repo": GRANTED_REPO})
        for req in self.transport.requests:
            dumped = json.dumps(req)
            self.assertNotIn("Authorization", dumped)
            self.assertNotIn("Bearer", dumped)


if __name__ == "__main__":
    unittest.main()
