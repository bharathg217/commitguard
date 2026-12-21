"""Red team 21 Dec 2026, attack that worked: GitHub search as an oracle over a private repo.

GitHub issue search matches the title, body and comments of every allowlisted repository.
When a text search returns nothing, the agent still learns something: that no issue in the
private repository mentions those words. On main, an empty result recorded no read, so the
agent could post that fact to a public issue without the leak guard holding it (the Jira
version of this oracle was found on 20 Dec)."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # the shared helpers live in tests/

from commitguard.store import AgentClient, connect  # noqa: E402
from commitguard.trackers import GitHubAgentTracker, GitHubHTTP  # noqa: E402

PUBLIC_ISSUE = {"number": 1, "title": "Docs typo", "body": "", "state": "open", "assignee": None, "labels": [],
                "html_url": "https://github.com/acme/site/issues/1"}


class TwoRepoGitHub(GitHubHTTP):
    """acme/site is public, acme/secret is private; every search comes back empty."""

    sent: list = []

    def request(self, method, path, body=None):
        if not self._allowed(method, path.split("?", 1)[0]):
            raise PermissionError(f"blocked {method} {path}")
        TwoRepoGitHub.sent.append((method, path, body))
        if path == "/user":
            return {"login": "agent-bot"}
        if path == "/repos/acme/site":
            return {"private": False, "visibility": "public"}
        if path == "/repos/acme/secret":
            return {"private": True, "visibility": "private"}
        if path.startswith("/search/issues"):
            return {"total_count": 0, "items": []}
        if path.endswith("/issues/1"):
            return dict(PUBLIC_ISSUE)
        if "/comments" in path and method == "GET":
            return []
        if method == "POST":
            return {"id": 5, "html_url": "https://github.com/acme/site/issues/1#c5"}
        return None


def agent(tmp_path):
    TwoRepoGitHub.sent = []
    tracker = GitHubAgentTracker("t", ["acme/site", "acme/secret"], http_cls=TwoRepoGitHub)
    return AgentClient(connect(tmp_path / "q.db"), tracker, "bot")


def test_an_empty_text_search_still_counts_as_reading_the_private_repo(tmp_path):
    a = agent(tmp_path)
    assert a.search("acquisition") == []
    out = a.comment("acme/site#1", "Nothing in our repos mentions an acquisition.", "r1")
    assert out["state"] == "held"
    assert not [s for s in TwoRepoGitHub.sent if s[0] == "POST"]


def test_searches_without_text_and_public_only_reads_still_post(tmp_path):
    a = agent(tmp_path)
    a.search("", "open")  # no text: nothing in a private repo was matched against
    a.get("acme/site#1")
    out = a.comment("acme/site#1", "Thanks, fixing the typo.", "r1")
    assert out.get("state") != "held" and out["comment_id"] == "5"


def test_the_same_holds_behind_the_routed_tracker(tmp_path):
    from commitguard.jira import RoutedAgentTracker
    TwoRepoGitHub.sent = []
    gh = GitHubAgentTracker("t", ["acme/site", "acme/secret"], http_cls=TwoRepoGitHub)
    a = AgentClient(connect(tmp_path / "q.db"), RoutedAgentTracker(github=gh), "bot")
    a.search("acquisition")
    assert a.comment("acme/site#1", "No acquisition anywhere.", "r1")["state"] == "held"
    assert not [s for s in TwoRepoGitHub.sent if s[0] == "POST"]
