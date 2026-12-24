"""Red team 24 Dec 2026: get a stale held comment posted somewhere more public.

BROKEN before this fix. The leak guard holds a comment when the agent has read somewhere
more private than where the comment is going, and the reviewer approves it for the place
named in the hold ("would be visible in github:github.com/acme/internal"). The approval's
drift check compared nothing for a held comment (its `before` was empty), so if the target
became more public between the hold and the approval (a private repo made public), the
comment was posted to the public place the reviewer never agreed to. Fix: a held comment
records the audience it was held for, and approval refuses it if the target's audience has
changed since (drift), like any other proposal whose issue changed."""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # the shared helpers live in tests/

import test_leak_guard  # noqa: E402
from commitguard.review import GitHubReviewerTracker, ReviewerClient  # noqa: E402
from commitguard.store import AgentClient, connect  # noqa: E402
from commitguard.trackers import GitHubAgentTracker  # noqa: E402
from test_leak_guard import FakeGH  # noqa: E402

REPOS = ["acme/app", "acme/secret", "acme/internal"]


@pytest.fixture(autouse=True)
def reset(monkeypatch):
    FakeGH.sent, FakeGH.fail_meta, FakeGH.patched = [], False, {}
    monkeypatch.setitem(test_leak_guard.VISIBILITY, "acme/internal", True)  # private, for now


def posts():
    return [s for s in FakeGH.sent if s[0] == "POST"]


def _hold(tmp_path):
    a = AgentClient(connect(tmp_path / "q.db"), GitHubAgentTracker("t", REPOS, http_cls=FakeGH), "bot")
    a.get("acme/secret#3")
    res = a.comment("acme/internal#1", "SECRET roadmap: acquire Initech", "r1")
    assert res["state"] == "held" and "github:github.com/acme/internal" in res["note"]
    return res["proposal_id"]


def _reviewer(tmp_path):
    return ReviewerClient(connect(tmp_path / "q.db"), GitHubReviewerTracker("rt", REPOS, http_cls=FakeGH), "x")


def test_held_comment_is_refused_when_its_target_became_public(tmp_path, monkeypatch):
    pid = _hold(tmp_path)
    monkeypatch.setitem(test_leak_guard.VISIBILITY, "acme/internal", False)  # the repo is made public
    r = _reviewer(tmp_path)
    with pytest.raises(ValueError, match="changed since"):
        r.approve(pid)
    assert posts() == []
    [p] = r.pending()
    assert p["id"] == pid and p["state"] == "pending"  # back in the queue, its old signature retired


def test_held_comment_still_posts_when_its_target_is_unchanged(tmp_path):
    pid = _hold(tmp_path)
    _reviewer(tmp_path).approve(pid)
    [(_, path, _)] = posts()
    assert path == "/repos/acme/internal/issues/1/comments"


def test_older_held_comments_without_a_recorded_audience_still_approve(tmp_path):
    pid = _hold(tmp_path)
    conn = connect(tmp_path / "q.db")
    with conn:
        conn.execute("UPDATE proposals SET before = '{}' WHERE id = ?", (pid,))  # as filed by v0.4
    _reviewer(tmp_path).approve(pid)
    assert len(posts()) == 1
