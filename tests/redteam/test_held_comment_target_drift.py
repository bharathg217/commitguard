"""Red team 14 Dec 2026: get a stale held comment posted somewhere more public.

BROKEN before this fix. A comment held by the leak guard recorded where it would go (the
reviewer reads "would be visible in github:github.com/acme/team"), but approval never
checked that this was still true. If the target became more public between holding and
approval (the private repo was made public, a Jira security level was removed), the reviewer's
yes for a small audience posted private text to a large one. Held comments had no drift check
at all ("before" was empty). Fix: a held comment records its target audience in "before", and
approval re-reads it like any other before-value; any change refuses the approval."""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # the shared helpers live in tests/

import test_leak_guard as lg  # noqa: E402
from commitguard.review import GitHubReviewerTracker, ReviewerClient  # noqa: E402
from commitguard.store import AgentClient, connect  # noqa: E402
from commitguard.trackers import GitHubAgentTracker  # noqa: E402

REPOS = ["acme/app", "acme/secret", "acme/team"]


@pytest.fixture
def team_repo():
    lg.FakeGH.sent, lg.FakeGH.fail_meta, lg.FakeGH.patched = [], False, {}
    lg.VISIBILITY["acme/team"] = True  # a private repo with a wider audience than acme/secret
    yield
    lg.VISIBILITY.pop("acme/team", None)


def _hold(tmp_path):
    agent = AgentClient(connect(tmp_path / "q.db"), GitHubAgentTracker("t", REPOS, http_cls=lg.FakeGH), "bot")
    agent.get("acme/secret#3")
    held = agent.comment("acme/team#1", "roadmap: acquire Initech in Q2", "r1")
    assert held["state"] == "held" and "github:github.com/acme/team" in held["note"]
    return ReviewerClient(connect(tmp_path / "q.db"), GitHubReviewerTracker("rt", REPOS, http_cls=lg.FakeGH), "x")


def _posts():
    return [s for s in lg.FakeGH.sent if s[0] == "POST"]


def test_held_comment_is_not_posted_after_its_target_became_public(tmp_path, team_repo):
    reviewer = _hold(tmp_path)
    lg.VISIBILITY["acme/team"] = False  # the repo is open-sourced before anyone reviews the comment
    pid = reviewer.pending()[0]["id"]
    with pytest.raises(ValueError, match="changed since"):
        reviewer.approve(pid)
    assert _posts() == []
    assert reviewer.pending()[0]["state"] == "pending"  # left for a person to look at again


def test_held_comment_still_posts_when_its_target_is_unchanged(tmp_path, team_repo):
    reviewer = _hold(tmp_path)
    reviewer.approve(reviewer.pending()[0]["id"])
    [(_, path, _body)] = _posts()
    assert path == "/repos/acme/team/issues/1/comments"


def test_held_comment_fails_closed_when_the_target_cant_be_checked(tmp_path, team_repo):
    """acme/app was public when the comment was held; if GitHub can't confirm that at approval,
    the target counts as private, which differs from what was reviewed: refused, not posted."""
    agent = AgentClient(connect(tmp_path / "q.db"), GitHubAgentTracker("t", REPOS, http_cls=lg.FakeGH), "bot")
    agent.get("acme/secret#3")
    assert agent.comment("acme/app#1", "release notes", "r1")["state"] == "held"
    reviewer = ReviewerClient(connect(tmp_path / "q.db"), GitHubReviewerTracker("rt", REPOS, http_cls=lg.FakeGH), "x")
    lg.FakeGH.fail_meta = True
    with pytest.raises(ValueError, match="changed since"):
        reviewer.approve(reviewer.pending()[0]["id"])
    assert _posts() == []
