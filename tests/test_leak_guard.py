"""Leak guard: after reading somewhere private, a comment to a more public place is held."""

import pytest

from commitguard.jira import JiraAgentTracker, RoutedAgentTracker
from commitguard.review import GitHubReviewerTracker, ReviewerClient, SqliteReviewerTracker
from commitguard.store import AgentClient, connect
from commitguard.trackers import GitHubAgentTracker, GitHubHTTP, SqliteAgentTracker
from test_jira_backend import FakeJira

VISIBILITY = {"acme/app": False, "acme/secret": True}  # repo -> private?


def gh_issue(repo, num, body="text"):
    return {"number": num, "title": f"{repo} issue", "body": body, "state": "open", "assignee": None,
            "labels": [], "comments": 0, "html_url": f"https://github.com/{repo}/issues/{num}",
            "repository_url": f"https://api.github.com/repos/{repo}"}


class FakeGH(GitHubHTTP):
    sent: list = []
    fail_meta = False
    patched: dict = {}  # (repo, number) -> PATCH bodies applied

    def request(self, method, path, body=None):
        if not self._allowed(method, path.split("?", 1)[0]):
            raise PermissionError(f"blocked {method} {path}")
        FakeGH.sent.append((method, path, body))
        parts = path.split("?", 1)[0].strip("/").split("/")
        if method == "GET" and len(parts) == 3 and parts[0] == "repos":
            if FakeGH.fail_meta:
                raise RuntimeError("GitHub API 500")
            private = VISIBILITY.get(f"{parts[1]}/{parts[2]}")
            return None if private is None else {"private": private,
                                                 "visibility": "private" if private else "public"}
        if method == "GET" and len(parts) == 5 and parts[3] == "issues":
            from test_github_backend import apply_patch
            raw = gh_issue(f"{parts[1]}/{parts[2]}", int(parts[4]), "SECRET roadmap: acquire Initech")
            return apply_patch(raw, FakeGH.patched.get((parts[2], parts[4]), {}))
        if method == "PATCH":
            key = (parts[2], parts[4])
            FakeGH.patched[key] = {**FakeGH.patched.get(key, {}), **body}
            return {}
        if method == "GET" and path.startswith("/search/issues"):
            return {"items": [gh_issue("acme/secret", 3)]}
        if method == "GET" and "/comments" in path:
            return []
        if method == "POST":
            return {"id": 77, "html_url": "https://github.com/x#c77"}
        if method == "GET" and path == "/user":
            return {"login": "agent-bot" if self._token == "t" else "bharath"}
        return None


@pytest.fixture(autouse=True)
def reset():
    FakeGH.sent, FakeGH.fail_meta, FakeGH.patched = [], False, {}
    FakeJira.sent, FakeJira.state = [], {}


def gh_agent(tmp_path, **kw):
    t = GitHubAgentTracker("t", ["acme/app", "acme/secret"], http_cls=FakeGH)
    return AgentClient(connect(tmp_path / "q.db"), t, "bot")


def posts():
    return [s for s in FakeGH.sent if s[0] == "POST"]


def test_private_read_then_public_comment_is_held_not_posted(tmp_path):
    a = gh_agent(tmp_path)
    a.get("acme/secret#3")
    res = a.comment("acme/app#1", "FYI: SECRET roadmap: acquire Initech", "r1")
    assert res["state"] == "held" and "github:github.com/acme/secret" in res["note"]
    assert posts() == []
    [p] = a.my_proposals("pending")
    assert "Initech" not in str(p) and "held comment" in p["changes"]["comment"]  # never echoed back


def test_search_results_count_as_read(tmp_path):
    a = gh_agent(tmp_path)
    a.search("roadmap")  # returns an issue from the private repo
    assert a.comment("acme/app#1", "summary", "r1")["state"] == "held"
    assert posts() == []


def test_public_only_reads_post_directly(tmp_path):
    a = gh_agent(tmp_path)
    a.get("acme/app#1")
    assert "comment_id" in a.comment("acme/app#2", "summary", "r1")
    assert len(posts()) == 1


def test_comment_back_into_the_same_private_repo_is_allowed(tmp_path):
    a = gh_agent(tmp_path)
    a.get("acme/secret#3")
    a.get("acme/app#1")
    assert "comment_id" in a.comment("acme/secret#4", "summary", "r1")


def test_unknown_visibility_fails_closed(tmp_path):
    FakeGH.fail_meta = True
    a = gh_agent(tmp_path)
    a.get("acme/app#1")  # can't confirm public: treated as private
    assert a.comment("acme/secret#4", "x", "r1")["state"] == "held"


def test_jira_read_then_github_comment_is_held(tmp_path):
    routed = RoutedAgentTracker(github=GitHubAgentTracker("t", ["acme/app"], http_cls=FakeGH),
                                jira=JiraAgentTracker("https://acme.atlassian.net", "e", "t", ["ENG"],
                                                      http_cls=FakeJira))
    a = AgentClient(connect(tmp_path / "q.db"), routed, "bot")
    a.get("ENG-7")
    res = a.comment("acme/app#1", "status from Jira", "r1")
    assert res["state"] == "held" and "jira:acme.atlassian.net/ENG" in res["note"]
    assert posts() == []


def test_agent_cannot_propose_a_comment_through_propose_update(tmp_path):
    with pytest.raises(ValueError):
        gh_agent(tmp_path).propose("acme/app#1", {"comment": "hi"}, "r", ["e"], "r1")


def test_held_comment_is_posted_only_after_a_human_approves(tmp_path):
    a = gh_agent(tmp_path)
    a.get("acme/secret#3")
    a.comment("acme/app#1", "release notes", "r1")
    r = ReviewerClient(connect(tmp_path / "q.db"),
                       GitHubReviewerTracker("rt", ["acme/app", "acme/secret"], http_cls=FakeGH), "x")
    r.approve(r.pending()[0]["id"])
    [(_, path, body)] = posts()
    assert path == "/repos/acme/app/issues/1/comments" and body["body"].startswith("```text\nrelease notes")
    assert "approved by bharath" in body["body"]


def test_held_comment_can_be_rejected_and_never_posts(tmp_path):
    a = gh_agent(tmp_path)
    a.get("acme/secret#3")
    a.comment("acme/app#1", "leak", "r1")
    r = ReviewerClient(connect(tmp_path / "q.db"),
                       GitHubReviewerTracker("rt", ["acme/app", "acme/secret"], http_cls=FakeGH), "x")
    r.reject(r.pending()[0]["id"], "would leak the roadmap")
    assert posts() == [] and a.my_proposals("rejected")


def test_held_comments_share_the_per_issue_cap(tmp_path):
    a = gh_agent(tmp_path)
    a.get("acme/secret#3")
    for i in range(2):
        a.comment("acme/app#1", f"try {i}", "r1")
    with pytest.raises(ValueError, match="pending proposals"):
        a.comment("acme/app#1", "try 4", "r1")


def test_local_demo_tracker_applies_a_held_comment(tmp_path):
    from commitguard.demo import seed
    conn = connect(tmp_path / "q.db")
    seed(conn)
    a = AgentClient(conn, SqliteAgentTracker(conn), "bot")
    a.remember("local:SEC-001")  # as if it had read a restricted issue
    assert a.comment("ENG-101", "note", "r1")["state"] == "held"
    r = ReviewerClient(conn, SqliteReviewerTracker(conn), "priya")
    r.approve(r.pending()[0]["id"])
    assert any(c["body"] == "note" for c in a.get("ENG-101")["comments"])


def test_visibility_is_rechecked_after_the_ttl(tmp_path, monkeypatch):
    from commitguard import trackers
    t = GitHubAgentTracker("t", ["acme/app"], http_cls=FakeGH)
    assert t.repo_audience("acme", "app") == "public"
    VISIBILITY["acme/app"] = True  # the repo was made private
    try:
        assert t.repo_audience("acme", "app") == "public"  # cached
        clock = trackers.time.monotonic() + trackers.VISIBILITY_TTL_SECONDS + 1
        monkeypatch.setattr(trackers.time, "monotonic", lambda: clock)
        assert t.repo_audience("acme", "app") == "github:github.com/acme/app"
    finally:
        VISIBILITY["acme/app"] = False


def test_github_network_errors_are_classified(monkeypatch):
    import urllib.error

    from commitguard import trackers
    from commitguard.review import REVIEWER_ALLOW

    def boom(*a, **k):
        raise urllib.error.URLError("reset")

    monkeypatch.setattr(trackers._OPENER, "open", boom)
    http = trackers.GitHubHTTP("t", REVIEWER_ALLOW)
    with pytest.raises(RuntimeError, match="unreachable"):
        http.request("GET", "/repos/acme/app/issues/1")
    with pytest.raises(trackers.ApplyUncertain):
        http.request("PATCH", "/repos/acme/app/issues/1", {"title": "x"})
