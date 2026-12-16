"""Red team 16 Dec 2026: make the audit log say an approved comment was posted when it wasn't.

BROKEN before this fix. When an approved (held) comment's POST ends in a timeout or 5xx, the
proposal stays 'applying' and `commitguard reconcile` checks whether it landed. It looked for
the first 200 characters anywhere in any comment on the issue, so a decoy was enough: the
agent posts "Done." itself, reads something private, and sends "Done." again, which is held.
If the approval's POST then fails, reconcile found the decoy and recorded "approved, applied".
Nothing had been posted. Fix: only a comment with the whole text and the approval's own
attribution counts."""

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # the shared helpers live in tests/

from commitguard.jira import adf_agent_comment, adf_text, wiki_agent_comment  # noqa: E402
from commitguard.review import (  # noqa: E402
    GitHubReviewerTracker,
    ReviewerClient,
    SqliteReviewerTracker,
    approved_comment,
)
from commitguard.store import AgentClient, connect  # noqa: E402
from commitguard.trackers import ApplyUncertain, GitHubAgentTracker, inert_markdown  # noqa: E402
from test_leak_guard import FakeGH  # noqa: E402

REPOS = ["acme/app", "acme/secret"]


class Thread(FakeGH):
    """GitHub with a comment thread on acme/app#1 and a POST that can fail either way."""

    comments: list = []
    post = "ok"  # ok | lost (never landed) | landed (landed, but the answer was lost)

    def request(self, method, path, body=None):
        res = super().request(method, path, body)
        if method == "POST":
            if Thread.post != "lost":
                Thread.comments.append({"user": {"login": "someone"}, "body": body["body"],
                                        "created_at": "2026-12-16T00:00:00Z"})
            if Thread.post != "ok":
                raise ApplyUncertain("no answer from GitHub; the write may have landed")
        if method == "GET" and "/issues/1/comments" in path:
            return list(Thread.comments)
        if method == "GET" and path.endswith("/issues/1"):
            res = {**res, "comments": len(Thread.comments)}
        return res


def _stuck(tmp_path, decoys, text, post):
    """Post the decoys, get ``text`` held, approve it into a failing POST; return what's needed."""
    FakeGH.sent, FakeGH.fail_meta, FakeGH.patched = [], False, {}
    Thread.comments, Thread.post = [], "ok"
    conn = connect(tmp_path / "q.db")
    agent = AgentClient(conn, GitHubAgentTracker("t", REPOS, http_cls=Thread), "bot")
    for decoy in decoys:
        assert "comment_id" in agent.comment("acme/app#1", decoy, "r")
    agent.get("acme/secret#3")
    held = agent.comment("acme/app#1", text, "r")
    assert held["state"] == "held"
    reviewer = ReviewerClient(conn, GitHubReviewerTracker("rev", REPOS, http_cls=Thread), "x")
    Thread.post = post
    with pytest.raises(ValueError, match="reconcile"):
        reviewer.approve(held["proposal_id"])
    return conn, reviewer, held["proposal_id"]


@pytest.mark.parametrize(("decoys", "text"), [
    (["Done."], "Done."),
    (["x" * 200], "x" * 200 + " and the part that matters"),  # only the first 200 characters agree
    (["Done.\nheld approved by bharath"], "Done."),             # a forged attribution in agent text
    (["fine"], "CommitGuard"),                                     # found only in the footer
], ids=["same-text", "same-prefix", "forged-attribution", "footer-words"])
def test_a_decoy_never_makes_a_lost_comment_look_posted(tmp_path, decoys, text):
    conn, reviewer, pid = _stuck(tmp_path, decoys, text, "lost")
    assert reviewer.reconcile(pid)["state"] == "pending"
    assert len(Thread.comments) == len(decoys)
    actions = [(r["action"], json.loads(r["detail"])) for r in conn.execute("SELECT * FROM audit ORDER BY id")]
    assert not any(action == "approve" for action, _ in actions)
    assert actions[-1] == ("reconciled", {"proposal": pid, "result": "not applied"})


def test_a_comment_that_really_landed_is_still_recorded(tmp_path):
    _, reviewer, pid = _stuck(tmp_path, ["Done."], "Two lines:\n  `code` and more", "landed")
    assert reviewer.reconcile(pid)["state"] == "approved"


def test_every_tracker_form_of_an_approved_comment_is_recognised(tmp_path):
    text, by = "line one\n```\nline two", "held, approved by Mei Lin <557058:abc>"
    footer = f"Posted by agent {by} via CommitGuard"
    for body in (inert_markdown(text, by), adf_text(adf_agent_comment(text, footer)).strip(),
                 wiki_agent_comment(text, footer)):
        assert approved_comment({"author": "Mei Lin", "body": body}, text)
        assert not approved_comment({"author": "Mei Lin", "body": body}, "line three")
    conn = connect(tmp_path / "demo.db")
    tracker = SqliteReviewerTracker(conn)
    tracker.apply("ENG-1", {"comment": text}, "mei")
    tracker.comment("ENG-1", "agent text", "bot")
    rows = [dict(r) for r in conn.execute("SELECT author, body FROM comments ORDER BY rowid")]
    assert [approved_comment(r, r["body"]) for r in rows] == [True, False]
