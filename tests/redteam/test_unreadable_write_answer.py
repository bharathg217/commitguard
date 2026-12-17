"""Red team, 17 December 2026: a write lands, but its answer can't be read.

On main, a cut-off or non-JSON answer to an approved write counted as "nothing happened": the
audit log said the approval was aborted although the tracker had changed, and an approved
comment went back to the queue, where approving it again posted it twice."""

import http.client
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # the shared helpers live in tests/

from commitguard import jira, trackers  # noqa: E402
from commitguard.review import (  # noqa: E402
    JIRA_REVIEWER_ALLOW,
    REVIEWER_ALLOW,
    GitHubReviewerTracker,
    ReviewerClient,
)
from commitguard.store import AgentClient, connect  # noqa: E402
from commitguard.trackers import GitHubAgentTracker, GitHubHTTP  # noqa: E402
from test_leak_guard import gh_issue  # noqa: E402

UNREADABLE = [b"<html>502 from a proxy</html>", b'{"id": 7', b"\xff\xfe{", http.client.IncompleteRead(b"{", 50)]
IDS = ["html", "cut off", "not text", "connection closed early"]


class Answer:
    def __init__(self, content):
        self.content = content

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def read(self):
        if isinstance(self.content, Exception):
            raise self.content
        return self.content


class GitHub:
    """A tiny GitHub behind the real GitHubHTTP: writes always land, their answer is ``broken``."""

    def __init__(self, broken):
        self.broken, self.issue, self.comments = broken, gh_issue("acme/app", 1), []

    def open(self, req, timeout=None):
        path = req.full_url.removeprefix("https://api.github.com").split("?")[0]
        body = json.loads(req.data) if req.data else None
        if req.get_method() == "PATCH":
            self.issue["title"] = body["title"]
            return Answer(self.broken)
        if req.get_method() == "POST":
            self.comments.append({"user": {"login": "bharath"}, "body": body["body"], "created_at": "2026-12-17"})
            return Answer(self.broken)
        agent = req.get_header("Authorization") == "Bearer t"
        res = {"/user": {"login": "agent-bot" if agent else "bharath"},
               "/repos/acme/app": {"private": False, "visibility": "public"},
               "/repos/acme/secret": {"private": True, "visibility": "private"},
               "/repos/acme/secret/issues/3": gh_issue("acme/secret", 3),
               "/repos/acme/app/issues/1": {**self.issue, "comments": len(self.comments)},
               "/repos/acme/app/issues/1/comments": self.comments}.get(path, [])
        return Answer(json.dumps(res).encode())


def _setup(tmp_path, monkeypatch, broken):
    site = GitHub(broken)
    monkeypatch.setattr(trackers, "_OPENER", site)
    repos = ["acme/app", "acme/secret"]
    conn = connect(tmp_path / "q.db")
    agent = AgentClient(conn, GitHubAgentTracker("t", repos), "bot")
    return site, conn, agent, ReviewerClient(conn, GitHubReviewerTracker("r", repos), "x")


def _actions(conn):
    return [r[0] for r in conn.execute("SELECT action FROM audit ORDER BY id")]


@pytest.mark.parametrize("broken", UNREADABLE, ids=IDS)
def test_an_approved_comment_is_not_posted_twice(tmp_path, monkeypatch, broken):
    site, conn, agent, reviewer = _setup(tmp_path, monkeypatch, broken)
    agent.get("acme/secret#3")
    pid = agent.comment("acme/app#1", "All set.", "r")["proposal_id"]
    with pytest.raises(ValueError, match="reconcile"):
        reviewer.approve(pid)
    with pytest.raises(ValueError, match="applying, not pending"):
        reviewer.approve(pid)
    assert len(site.comments) == 1
    assert reviewer.reconcile(pid)["state"] == "approved" and "approve_aborted" not in _actions(conn)


@pytest.mark.parametrize("broken", UNREADABLE, ids=IDS)
def test_a_change_that_landed_is_never_audited_as_aborted(tmp_path, monkeypatch, broken):
    site, conn, agent, reviewer = _setup(tmp_path, monkeypatch, broken)
    pid = agent.propose("acme/app#1", {"title": "New title"}, "why", ["e"], "r")["proposal_id"]
    with pytest.raises(ValueError, match="reconcile"):
        reviewer.approve(pid)
    assert site.issue["title"] == "New title"
    assert "apply_uncertain" in _actions(conn) and "approve_aborted" not in _actions(conn)
    assert reviewer.reconcile(pid)["state"] == "approved"


@pytest.mark.parametrize("broken", UNREADABLE, ids=IDS)
def test_both_clients_call_an_unreadable_write_uncertain_and_an_unreadable_read_an_error(monkeypatch, broken):
    class Opener:
        def open(self, req, timeout=None):
            return Answer(broken)

    monkeypatch.setattr(trackers, "_OPENER", Opener())
    monkeypatch.setattr(jira, "_OPENER", Opener())
    github = GitHubHTTP("t", REVIEWER_ALLOW)
    cloud = jira.JiraHTTP("https://acme.atlassian.net", "a@b.c", "t", JIRA_REVIEWER_ALLOW)
    for http_, method, path in ((github, "PATCH", "/repos/acme/app/issues/1"),
                                (cloud, "PUT", "/rest/api/3/issue/ENG-1")):
        with pytest.raises(trackers.ApplyUncertain):
            http_.request(method, path, {})
        with pytest.raises(RuntimeError, match="unreadable"):
            http_.request("GET", path)
