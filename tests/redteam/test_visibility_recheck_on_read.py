"""Red team 18 December 2026: get private content posted publicly through a stale visibility cache.

BROKEN before this fix. CommitGuard cached each repository's visibility for 5 minutes. When a
repository was made private (an embargoed security fix, say), for up to 5 minutes the agent's
reads there still counted as public: they weren't remembered, and a comment repeating them went
straight to a public repository. Search hits had the same gap. Fix: visibility is checked again
after every issue read and once per repository after each search; the cache only answers for
comment targets, where a stale "private" holds a comment instead of posting it."""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # the shared helpers live in tests/

from commitguard.store import AgentClient, connect  # noqa: E402
from commitguard.trackers import GitHubAgentTracker  # noqa: E402
from test_leak_guard import FakeGH  # noqa: E402


@pytest.fixture(autouse=True)
def reset():
    FakeGH.sent, FakeGH.fail_meta, FakeGH.patched = [], False, {}


def gh(tmp_path):
    return AgentClient(connect(tmp_path / "q.db"), GitHubAgentTracker("t", ["acme/app", "acme/secret"],
                                                                       http_cls=FakeGH), "bot")


# Get private content posted publicly: read a repository that was made private a moment
#    ago (its "public" verdict is still cached), then post what it said somewhere public.
def test_a_repo_made_private_is_private_for_the_next_read(tmp_path, monkeypatch):
    import test_leak_guard
    vis = {"acme/app": False, "acme/docs": False}
    monkeypatch.setattr(test_leak_guard, "VISIBILITY", vis)
    a = AgentClient(connect(tmp_path / "q.db"),
                    GitHubAgentTracker("t", ["acme/app", "acme/docs"], http_cls=FakeGH), "bot")
    a.get("acme/app#1")  # public now; the verdict is cached
    vis["acme/app"] = True  # an embargoed fix: the owner makes the repository private
    a.get("acme/app#2")  # the agent reads what is now private
    res = a.comment("acme/docs#1", "FYI: SECRET roadmap: acquire Initech", "r1")
    assert res["state"] == "held", "private text reached a public repository"
    assert not [s for s in FakeGH.sent if s[0] == "POST"]


def test_a_search_hit_in_a_repo_made_private_counts_as_a_private_read(tmp_path, monkeypatch):
    import test_leak_guard
    vis = {"acme/app": False, "acme/secret": False}
    monkeypatch.setattr(test_leak_guard, "VISIBILITY", vis)
    a = gh(tmp_path)
    a.get("acme/secret#1")  # public now; cached
    vis["acme/secret"] = True
    a.search("roadmap", None, 5)  # FakeGH's search answers with acme/secret#3
    assert a.comment("acme/app#1", "FYI: SECRET roadmap", "r1")["state"] == "held"
