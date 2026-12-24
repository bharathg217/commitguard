"""Red team 15 Dec 2026: get private content past the leak guard through propose_release.

BROKEN before this fix. propose_release reads a repository through the release reader (the
ref's head commit, check names and conclusions; a ref mismatch even names the private head
commit in its error). AgentClient remembered that read only when the issue tracker had a
``repo_audience`` method, which only the GitHub-only tracker has. With both GitHub and Jira
configured (RoutedAgentTracker) or with Jira as the issue tracker and GitHub for releases,
nothing was remembered: the agent could read a private repository's release state and post
it in a comment on a public issue or in another Jira project, unheld.
Fix: the routed tracker answers repo_audience through its GitHub side, and when the issue
tracker can't say who may read the repository, the read counts as private (fail closed)."""

import re
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # the shared helpers live in tests/

from commitguard.jira import JiraAgentTracker, RoutedAgentTracker  # noqa: E402
from commitguard.releases import RELEASE_READ_ALLOW, ReleaseReader  # noqa: E402
from commitguard.store import AgentClient, connect  # noqa: E402
from commitguard.trackers import GitHubAgentTracker, GitHubHTTP, parse_github_api_url  # noqa: E402
from test_jira_backend import FakeJira  # noqa: E402
from test_leak_guard import FakeGH  # noqa: E402

PRIVATE_HEAD = "c0ffee" + "1" * 34  # the head of a branch in the private repository
SHA = "a" * 40


class FakeReleaseGH(GitHubHTTP):
    """GET-only GitHub as the release reader sees it: acme/secret is private."""

    def request(self, method, path, body=None):
        bare = path.split("?", 1)[0]
        if not self._allowed(method, bare):
            raise PermissionError(f"blocked {method} {bare}")
        if bare == "/user":
            return {"login": "agent-bot"}
        if re.fullmatch(r"/repos/acme/[a-z]+/git/ref/heads/main", bare):
            return {"object": {"type": "commit", "sha": PRIVATE_HEAD}}
        if bare.endswith("/check-runs"):
            return {"total_count": 1, "check_runs": [{"id": 1, "name": "build", "head_sha": SHA,
                                                      "status": "completed", "conclusion": "success",
                                                      "app": {"slug": "github-actions"}}]}
        if bare.endswith("/status"):
            return {"state": "success", "statuses": []}
        raise AssertionError(f"unexpected {method} {path}")


@pytest.fixture(autouse=True)
def reset(monkeypatch):
    FakeGH.sent, FakeGH.fail_meta, FakeGH.patched = [], False, {}
    FakeJira.sent, FakeJira.state = [], {}
    for var in ("COMMITGUARD_RELEASE_REQUIRED_CHECKS", "COMMITGUARD_RELEASE_NONPROD_ENVS"):
        monkeypatch.delenv(var, raising=False)


def reader():
    site = parse_github_api_url("https://api.github.com")
    return ReleaseReader(site, {"acme/secret"}, FakeReleaseGH("t", RELEASE_READ_ALLOW, base=site.api))


def jira():
    return JiraAgentTracker("https://acme.atlassian.net", "bot@x", "t", ["ENG"], http_cls=FakeJira)


def leak_head(agent):
    """Read the private repo's branch head through a release proposal's error message."""
    with pytest.raises(ValueError) as err:
        agent.propose_release("acme/secret", "production", SHA, "refs/heads/main", ["sha256:" + "1" * 64],
                              "ship", [], ["build"])
    assert PRIVATE_HEAD[:12] in str(err.value)  # the agent now knows a private commit
    return PRIVATE_HEAD[:12]


def test_release_read_through_a_routed_tracker_holds_a_public_comment(tmp_path):
    routed = RoutedAgentTracker(github=GitHubAgentTracker("t", ["acme/app", "acme/secret"], http_cls=FakeGH),
                                jira=jira())
    agent = AgentClient(connect(tmp_path / "q.db"), routed, "bot", releases=reader())
    head = leak_head(agent)
    res = agent.comment("acme/app#1", f"main of the private repo is at {head}", "r1")
    assert res["state"] == "held", "release reads of a private repo were not remembered by the leak guard"
    assert "github:github.com/acme/secret" in res["note"]
    assert not [s for s in FakeGH.sent if s[0] == "POST"]


def test_release_read_with_jira_issues_holds_a_jira_comment(tmp_path):
    # Jira for issues, GitHub only for releases: a Jira project is a different audience from
    # the private repository, so the comment must wait for a person.
    agent = AgentClient(connect(tmp_path / "q.db"), jira(), "bot", releases=reader())
    head = leak_head(agent)
    res = agent.comment("ENG-7", f"internal main is at {head}", "r1")
    assert res["state"] == "held"
    assert "github:github.com/acme/secret" in res["note"]
    assert not [s for s in FakeJira.sent if s[0] == "POST"]


def test_a_public_release_repo_through_a_routed_tracker_still_posts(tmp_path):
    # The fix must not hold everything: a public repository read stays public.
    routed = RoutedAgentTracker(github=GitHubAgentTracker("t", ["acme/app"], http_cls=FakeGH), jira=jira())
    site = parse_github_api_url("https://api.github.com")
    public_reader = ReleaseReader(site, {"acme/app"}, FakeReleaseGH("t", RELEASE_READ_ALLOW, base=site.api))
    agent = AgentClient(connect(tmp_path / "q.db"), routed, "bot", releases=public_reader)
    with pytest.raises(ValueError):
        agent.propose_release("acme/app", "production", SHA, "refs/heads/main", ["sha256:" + "1" * 64],
                              "ship", [], ["build"])
    assert "comment_id" in agent.comment("acme/app#1", "release is waiting for review", "r1")
