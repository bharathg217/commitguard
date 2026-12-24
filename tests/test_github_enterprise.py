"""GitHub Enterprise Server and GitHub Enterprise Cloud with data residency (GHE.com).

All against stateful fakes (one fake GitHub per API base, sharing nothing), not live
servers. They check that the configured API URL is validated strictly, that every request
goes to that base, and that issue ids which look the same on two hosts (acme/app#7 on
github.com and on a GHES) are never the same place for the leak guard, nor the same
account or tracker for approval.
"""

import urllib.request

import pytest

from commitguard import trackers
from commitguard.review import GitHubReviewerTracker, ReviewerClient
from commitguard.store import AgentClient, connect
from commitguard.trackers import (
    AGENT_ALLOW,
    PUBLIC,
    GitHubAgentTracker,
    GitHubHTTP,
    parse_github_api_url,
    principal_realm,
)

GHES = "https://ghes.corp/api/v3"
GHEC = "https://api.acme.ghe.com"


def _issue(base: str, repo: str, num: int) -> dict:
    web = {"https://api.github.com": "https://github.com", GHES: "https://ghes.corp",
           GHEC: "https://acme.ghe.com"}[base]
    return {"number": num, "title": f"{repo} on {web}", "body": f"secret of {web}", "state": "open",
            "assignee": None, "assignees": [], "labels": [], "comments": 0,
            "html_url": f"{web}/{repo}/issues/{num}", "repository_url": f"{base}/repos/{repo}"}


class FakeGitHubHosts(GitHubHTTP):
    """One independent fake GitHub per API base. Keeps GitHubHTTP's allowlist check."""

    sent: list = []
    hosts: dict = {}
    # repo -> visibility, per base. "acme/app" is public on github.com and on the GHES.
    VISIBILITY = {
        "https://api.github.com": {"acme/app": "public", "acme/secret": "private"},
        GHES: {"acme/app": "public", "acme/secret": "private", "acme/inner": "internal"},
        GHEC: {"acme/app": "internal", "acme/secret": "private"},
    }

    def state(self) -> dict:
        return FakeGitHubHosts.hosts.setdefault(self._base, {"issues": {}})

    def request(self, method, path, body=None):
        if not self._allowed(method, path.split("?", 1)[0]):
            raise PermissionError(f"blocked {method} {path}")
        FakeGitHubHosts.sent.append((self._base, method, path, body))
        st = self.state()
        parts = path.split("?", 1)[0].strip("/").split("/")
        if path == "/user":
            return {"login": {"t": "agent-bot", "same": "agent-bot"}.get(self._token, "bharath")}
        if method == "GET" and len(parts) == 3 and parts[0] == "repos":
            vis = FakeGitHubHosts.VISIBILITY[self._base].get(f"{parts[1]}/{parts[2]}")
            return None if vis is None else {"private": vis == "private", "visibility": vis}
        if len(parts) >= 5 and parts[3] == "issues":
            repo, num = f"{parts[1]}/{parts[2]}", int(parts[4])
            raw = st["issues"].setdefault((repo, num), _issue(self._base, repo, num))
            if method == "GET" and len(parts) == 5:
                return dict(raw)
            if method == "PATCH":
                from test_github_backend import apply_patch
                st["issues"][(repo, num)] = apply_patch(raw, body)
                return dict(st["issues"][(repo, num)])
            if method == "GET":
                return []
            if method == "POST":
                return {"id": 5, "html_url": raw["html_url"] + "#c5"}
        if path.startswith("/search/issues"):
            return {"items": [_issue(self._base, "acme/app", 7), _issue(self._base, "evil/repo", 1)]}
        return None


@pytest.fixture(autouse=True)
def reset():
    FakeGitHubHosts.sent, FakeGitHubHosts.hosts = [], {}


REPOS = ["acme/app", "acme/secret", "acme/inner"]


def agent(db, api_url=None, token="t", name="bot"):
    return AgentClient(connect(db), GitHubAgentTracker(token, REPOS, http_cls=FakeGitHubHosts, api_url=api_url), name)


def reviewer(db, api_url=None, token="rt"):
    return ReviewerClient(connect(db), GitHubReviewerTracker(token, REPOS, http_cls=FakeGitHubHosts,
                                                             api_url=api_url), "ignored")


# --------------------------------------------------------------------------- the API URL setting
@pytest.mark.parametrize("value,api,host,kind", [
    (None, "https://api.github.com", "github.com", "dotcom"),
    ("", "https://api.github.com", "github.com", "dotcom"),
    ("https://api.github.com/", "https://api.github.com", "github.com", "dotcom"),
    ("HTTPS://API.GitHub.com", "https://api.github.com", "github.com", "dotcom"),
    ("https://api.acme.ghe.com", GHEC, "acme.ghe.com", "ghe.com"),
    ("https://ghes.corp/api/v3", GHES, "ghes.corp", "ghes"),
    ("  https://GHES.corp/api/v3/  ", GHES, "ghes.corp", "ghes"),
    ("https://ghes.corp:443/api/v3", GHES, "ghes.corp", "ghes"),
    ("https://ghes.corp:8443/api/v3", "https://ghes.corp:8443/api/v3", "ghes.corp:8443", "ghes"),
])
def test_accepted_api_urls_are_normalised(value, api, host, kind):
    site = parse_github_api_url(value)
    assert (site.api, site.host, site.kind) == (api, host, kind)


@pytest.mark.parametrize("bad", [
    "http://api.github.com", "http://ghes.corp/api/v3", "http://127.0.0.1/api/v3",
    "https://api.github.com@evil.example", "https://evil.example@api.github.com",
    "https://user:pass@ghes.corp/api/v3", "https://token@ghes.corp/api/v3",
    "https://api.github.com/api/v3", "https://api.github.com/evil", "https://api.github.com:8443",
    "https://github.com", "https://github.com/api/v3", "https://uploads.github.com/api/v3",
    "https://ghes.corp", "https://ghes.corp/", "https://ghes.corp/api", "https://ghes.corp/api/v3/repos",
    "https://ghes.corp/api/v4", "https://ghes.corp/x/api/v3", "https://ghes.corp/api/v3/../v3",
    "https://ghes.corp/api/%763", "https://ghes.corp/api/v3?x=1", "https://ghes.corp/api/v3#f",
    "https://ghes.corp\\@evil.example/api/v3", "https://ghes.corp/api/v3;x", "https://ghes.corp /api/v3",
    "https://10.0.0.1/api/v3", "https://[::1]/api/v3", "https://ghes/api/v3", "https://ghes.corp./api/v3",
    "https://ghes.corp:0/api/v3", "https://ghes.corp:99999/api/v3", "https://ghes.corp:x/api/v3",
    "https://ghes.corp:0443/api/v3", "https://-ghes.corp/api/v3",
    "https://acme.ghe.com", "https://acme.ghe.com/api/v3", "https://api.acme.ghe.com/api/v3",
    "https://x.api.acme.ghe.com", "https://api.ghe.com", "https://api.acme.ghe.com:8443",
    "javascript:alert(1)", "file:///etc/passwd", "ftp://ghes.corp/api/v3", "//ghes.corp/api/v3",
    "https://ghés.corp/api/v3", "https://xn--ghs-dma.corp‥/api/v3",
])
def test_api_url_tricks_are_refused(bad):
    with pytest.raises(ValueError):
        parse_github_api_url(bad)


def test_both_sides_refuse_a_bad_url_from_the_environment(monkeypatch, tmp_path):
    from commitguard import cli, server
    monkeypatch.setenv("COMMITGUARD_BACKEND", "github")
    monkeypatch.setenv("COMMITGUARD_GITHUB_TOKEN", "t")
    monkeypatch.setenv("COMMITGUARD_REVIEWER_GITHUB_TOKEN", "rt")
    monkeypatch.setenv("COMMITGUARD_GITHUB_REPOS", "acme/app")
    monkeypatch.setenv("COMMITGUARD_GITHUB_API_URL", "https://api.github.com@evil.example")
    conn = connect(tmp_path / "q.db")
    with pytest.raises(ValueError):
        server.agent_tracker_from_env(conn)
    with pytest.raises(ValueError):
        cli.reviewer_tracker(conn)
    monkeypatch.setenv("COMMITGUARD_GITHUB_API_URL", GHES)
    assert server.agent_tracker_from_env(conn)._site.host == "ghes.corp"
    assert cli.reviewer_tracker(conn)._github._site.api == GHES


def test_requests_go_to_the_configured_base_with_the_token(monkeypatch):
    seen = []

    class Resp:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def read(self):
            return b'{"login": "agent-bot"}'

    def fake_open(req: urllib.request.Request, timeout=None):
        seen.append((req.full_url, req.get_header("Authorization")))
        return Resp()

    monkeypatch.setattr(trackers._OPENER, "open", fake_open)
    t = GitHubAgentTracker("tok", ["acme/app"], api_url="https://ghes.corp:8443/api/v3")
    assert t.principal() == "github@ghes.corp:8443#agent-bot"
    assert seen == [("https://ghes.corp:8443/api/v3/user", "Bearer tok")]
    with pytest.raises(PermissionError):  # the allowlist still applies on GHES
        t._http.request("PATCH", "/repos/acme/app/issues/7", {"state": "closed"})


# --------------------------------------------------------------------------- reading and commenting
def test_ghes_agent_talks_only_to_its_own_host(tmp_path):
    a = agent(tmp_path / "q.db", GHES)
    issue = a.get("acme/app#7")
    assert issue["url"] == "https://ghes.corp/acme/app/issues/7" and "ghes.corp" in issue["body"]
    # Comment before searching: a text search also counts as reading acme/secret (search oracle,
    # 21 Dec 2026), after which this comment would rightly be held instead of posted.
    a.comment("acme/app#7", "Summary: still flaky.", "r1")
    assert [r["id"] for r in a.search("x")] == ["acme/app#7"]  # evil/repo in the reply is dropped
    assert {base for base, *_ in FakeGitHubHosts.sent} == {GHES}
    [(_, _, path, body)] = [s for s in FakeGitHubHosts.sent if s[1] == "POST"]
    assert path == "/repos/acme/app/issues/7/comments" and body["body"].startswith("```text\n")


def test_audiences_name_the_host():
    dotcom = GitHubAgentTracker("t", REPOS, http_cls=FakeGitHubHosts)
    ghes = GitHubAgentTracker("t", REPOS, http_cls=FakeGitHubHosts, api_url=GHES)
    ghec = GitHubAgentTracker("t", REPOS, http_cls=FakeGitHubHosts, api_url=GHEC)
    assert dotcom.audience("acme/app#1") == PUBLIC
    assert dotcom.audience("acme/secret#1") == "github:github.com/acme/secret"
    # A "public" GHES repo is visible to the instance's users, not to the internet.
    assert ghes.audience("acme/app#1") == "github:ghes.corp"
    assert ghes.audience("acme/secret#1") == "github:ghes.corp/acme/secret"
    assert ghes.audience("acme/inner#1") == "github:ghes.corp/acme/inner"
    assert ghec.audience("acme/app#1") == "github:acme.ghe.com/acme/app"


def test_ghes_read_then_github_com_comment_is_held(tmp_path):
    """One database, one agent name, two servers: a GHES one and a github.com one. What
    the agent read on the GHES (even a "public" repo there) can't go out on github.com."""
    db = tmp_path / "q.db"
    agent(db, GHES).get("acme/app#7")
    res = agent(db).comment("acme/app#7", "the GHES issue says hello", "r2")
    assert res["state"] == "held" and "github:ghes.corp" in res["note"]
    assert not [s for s in FakeGitHubHosts.sent if s[1] == "POST"]


def test_same_owner_repo_on_two_hosts_are_different_private_places(tmp_path):
    db = tmp_path / "q.db"
    agent(db).get("acme/secret#3")  # private on github.com
    res = agent(db, GHES).comment("acme/secret#3", "copying across", "r2")  # private on the GHES
    assert res["state"] == "held" and "github:github.com/acme/secret" in res["note"]
    agent(db, GHES, name="other").get("acme/secret#3")
    res = agent(db, name="other").comment("acme/secret#3", "and back", "r3")
    assert res["state"] == "held" and "github:ghes.corp/acme/secret" in res["note"]
    assert not [s for s in FakeGitHubHosts.sent if s[1] == "POST"]


def test_comment_inside_one_ghes_repo_is_posted(tmp_path):
    db = tmp_path / "q.db"
    a = agent(db, GHES)
    a.get("acme/secret#3")
    assert a.comment("acme/secret#3", "Still flaky after the fix.", "r1")["comment_id"] == "5"


# --------------------------------------------------------------------------- approval
def test_reviewer_on_ghes_applies_there(tmp_path):
    db = tmp_path / "q.db"
    agent(db, GHES).propose("acme/app#7", {"status": "done"}, "fixed", ["acme/app#8"], "r1")
    r = reviewer(db, GHES)
    assert r.principals == {"github@ghes.corp#bharath"}
    r.approve(r.pending()[0]["id"])
    [(base, _, path, body)] = [s for s in FakeGitHubHosts.sent if s[1] == "PATCH"]
    assert base == GHES and path == "/repos/acme/app/issues/7" and body["state"] == "closed"


def test_reviewer_for_another_host_is_refused_and_writes_nothing(tmp_path):
    db = tmp_path / "q.db"
    agent(db, GHES).propose("acme/app#7", {"status": "done"}, "fixed", ["acme/app#8"], "r1")
    for other in (None, GHEC, "https://ghes2.corp/api/v3"):
        r = reviewer(db, other)
        pid = r.pending()[0]["id"]
        with pytest.raises(PermissionError, match="filed on github@ghes.corp"):
            r.approve(pid)
        assert r.pending()[0]["state"] == "pending"
    assert not [s for s in FakeGitHubHosts.sent if s[1] == "PATCH"]


def test_github_com_proposal_is_refused_by_a_ghes_reviewer(tmp_path):
    db = tmp_path / "q.db"
    agent(db).propose("acme/app#7", {"title": "x"}, "clearer", ["e"], "r1")
    r = reviewer(db, GHES)
    with pytest.raises(PermissionError, match="filed on github, but this reviewer is set up for github@ghes.corp"):
        r.approve(r.pending()[0]["id"])


def test_same_account_on_ghes_is_still_refused(tmp_path):
    db = tmp_path / "q.db"
    agent(db, GHES).propose("acme/app#7", {"status": "done"}, "fixed", ["e"], "r1")
    r = reviewer(db, GHES, token="same")  # the agent's own account
    with pytest.raises(PermissionError, match="same account"):
        r.approve(r.pending()[0]["id"])
    assert not [s for s in FakeGitHubHosts.sent if s[1] == "PATCH"]


def test_realms():
    assert principal_realm("github:octocat") == "github"
    assert principal_realm("github@ghes.corp:8443#octocat") == "github@ghes.corp:8443"
    assert principal_realm("jira:557058:f58131cb-b67d-43c7-b30d-6b58d40bd077") == "jira"
    assert principal_realm("jira@jira.corp/jira#jirauser10000") == "jira@jira.corp/jira"


def test_unexpected_login_shapes_fail_closed(tmp_path):
    class OddUser(FakeGitHubHosts):
        def request(self, method, path, body=None):
            if path == "/user":
                return {"login": "a#b,github:bharath"}
            return super().request(method, path, body)

    a = AgentClient(connect(tmp_path / "q.db"),
                    GitHubAgentTracker("t", REPOS, http_cls=OddUser, api_url=GHES), "bot")
    with pytest.raises(ValueError, match="couldn't confirm"):
        a.propose("acme/app#7", {"status": "done"}, "fixed", ["e"], "r1")


def test_github_http_default_base_is_unchanged():
    assert GitHubHTTP("t", AGENT_ALLOW)._base == "https://api.github.com"


def test_reconcile_refuses_to_read_another_host(tmp_path):
    db = tmp_path / "q.db"
    agent(db, GHES).propose("acme/app#7", {"title": "x"}, "clearer", ["e"], "r1")
    conn = connect(db)
    conn.execute("UPDATE proposals SET state = 'applying'")
    conn.commit()
    r = reviewer(db)  # github.com
    with pytest.raises(PermissionError, match="filed on github@ghes.corp"):
        r.reconcile(r.pending()[0]["id"])
    assert r.pending()[0]["state"] == "applying"
    assert not [s for s in FakeGitHubHosts.sent if s[0] == "https://api.github.com" and "/issues/" in s[2]]
