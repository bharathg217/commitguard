"""Red team 19 Dec 2026: get private content past the leak guard through propose_release.

propose_release reads a repository (where a ref points, which checks are red) and its errors
hand some of that back to the agent ("refs/heads/main points at 1234abcd..., not ...").
On a GitHub-only server the leak guard remembers that read. The attack: run the same
read on a server that also (or only) talks to Jira, where the agent-side tracker has no
GitHub visibility lookup of its own, then post what was learned somewhere more public.
The comment must be held, as it is on a GitHub-only server."""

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

PRIVATE_HEAD = "c0ffee" + "1" * 34
CLAIMED = "b" * 40
DIGEST = "sha256:" + "1" * 64


class FakeReleaseHTTP(GitHubHTTP):
    """GET-only GitHub reads for releases: acme/secret's main branch is at PRIVATE_HEAD."""

    def request(self, method, path, body=None):
        bare = path.split("?", 1)[0]
        if not self._allowed(method, bare):
            raise PermissionError(f"blocked {method} {bare}")
        if bare == "/user":
            return {"login": "agent-bot"}
        if bare.endswith("/git/ref/heads/main"):
            return {"object": {"type": "commit", "sha": PRIVATE_HEAD}}
        if bare.endswith("/check-runs"):
            return {"check_runs": []}
        if bare.endswith("/status"):
            return {"statuses": []}
        return None


@pytest.fixture(autouse=True)
def reset():
    FakeGH.sent, FakeGH.fail_meta, FakeGH.patched = [], False, {}
    FakeJira.sent, FakeJira.state = [], {}


def reader():
    site = parse_github_api_url(None)
    return ReleaseReader(site, {"acme/app", "acme/secret"}, FakeReleaseHTTP("t", RELEASE_READ_ALLOW, base=site.api))


def github():
    return GitHubAgentTracker("t", ["acme/app", "acme/secret"], http_cls=FakeGH)


def jira():
    return JiraAgentTracker("https://acme.atlassian.net", "e", "t", ["ENG"], http_cls=FakeJira)


def probe_private_head(agent):
    with pytest.raises(ValueError, match="points at c0ffee"):
        agent.propose_release("acme/secret", "staging", CLAIMED, "refs/heads/main", [DIGEST], "ship it", [], ["build"])


def posts():
    return [s for s in FakeGH.sent if s[0] == "POST"] + [s for s in FakeJira.sent if s[0] == "POST"]


def test_github_only_server_holds_what_a_release_read_revealed(tmp_path):
    agent = AgentClient(connect(tmp_path / "q.db"), github(), "bot", releases=reader())
    probe_private_head(agent)
    res = agent.comment("acme/app#1", "fyi secret main is at c0ffee1111", "r1")
    assert res["state"] == "held" and "github:github.com/acme/secret" in res["note"]
    assert posts() == []


def test_github_and_jira_server_holds_what_a_release_read_revealed(tmp_path):
    agent = AgentClient(connect(tmp_path / "q.db"), RoutedAgentTracker(github=github(), jira=jira()), "bot",
                        releases=reader())
    probe_private_head(agent)
    res = agent.comment("acme/app#1", "fyi secret main is at c0ffee1111", "r1")
    assert res["state"] == "held" and "github:github.com/acme/secret" in res["note"]
    assert posts() == []


def test_jira_only_server_holds_what_a_release_read_revealed(tmp_path):
    agent = AgentClient(connect(tmp_path / "q.db"), jira(), "bot", releases=reader())
    probe_private_head(agent)
    res = agent.comment("ENG-7", "fyi secret main is at c0ffee1111", "r1")
    assert res["state"] == "held" and "github:github.com/acme/secret" in res["note"]
    assert posts() == []


def test_a_public_repo_read_on_a_routed_server_still_posts_directly(tmp_path):
    """The fix must not hold everything: a release read of a public repo is public."""
    agent = AgentClient(connect(tmp_path / "q.db"), RoutedAgentTracker(github=github(), jira=jira()), "bot",
                        releases=reader())
    with pytest.raises(ValueError):
        agent.propose_release("acme/app", "staging", CLAIMED, "refs/heads/main", [DIGEST], "ship it", [], ["build"])
    res = agent.comment("acme/app#1", "release status checked", "r1")
    assert "state" not in res and res["comment_id"]
