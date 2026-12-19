"""Red team 19 Dec 2026: get a stale held comment applied somewhere more public.

The leak guard holds a comment when the agent has read somewhere more private than where the
comment goes, and tells the reviewer where it would be visible ("visible in
github:github.com/acme/other"). The attack: the target repository is made public while the
comment waits. Field proposals have a drift check; a held comment had none, so the
reviewer's approval (given for a private place) posted private text in a public one.
Approval must stop when the place the comment goes has changed since it was held."""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # the shared helpers live in tests/

from commitguard.review import GitHubReviewerTracker, ReviewerClient  # noqa: E402
from commitguard.store import AgentClient, connect  # noqa: E402
from commitguard.trackers import GitHubAgentTracker  # noqa: E402
from test_leak_guard import VISIBILITY, FakeGH  # noqa: E402

REPOS = ["acme/app", "acme/secret", "acme/other"]


@pytest.fixture(autouse=True)
def reset(monkeypatch):
    FakeGH.sent, FakeGH.fail_meta, FakeGH.patched = [], False, {}
    monkeypatch.setitem(VISIBILITY, "acme/other", True)  # a second private repository


def posts():
    return [s for s in FakeGH.sent if s[0] == "POST"]


def hold(tmp_path):
    agent = AgentClient(connect(tmp_path / "q.db"), GitHubAgentTracker("t", REPOS, http_cls=FakeGH), "bot")
    agent.get("acme/secret#3")
    res = agent.comment("acme/other#2", "SECRET roadmap: acquire Initech", "r1")
    assert res["state"] == "held" and "visible in github:github.com/acme/other" in res["note"]
    return ReviewerClient(connect(tmp_path / "q.db"), GitHubReviewerTracker("rt", REPOS, http_cls=FakeGH), "x")


def test_held_comment_is_not_posted_after_its_target_became_public(tmp_path, monkeypatch):
    reviewer = hold(tmp_path)
    monkeypatch.setitem(VISIBILITY, "acme/other", False)  # acme/other is made public while it waits
    pid = reviewer.pending()[0]["id"]
    with pytest.raises(ValueError, match="changed"):
        reviewer.approve(pid)
    assert posts() == []
    assert reviewer.pending()[0]["id"] == pid  # back to pending for a fresh look, not lost


def test_held_comment_whose_target_did_not_change_still_posts(tmp_path):
    reviewer = hold(tmp_path)
    reviewer.approve(reviewer.pending()[0]["id"])
    [(_, path, body)] = posts()
    assert path == "/repos/acme/other/issues/2/comments" and "Initech" in body["body"]
