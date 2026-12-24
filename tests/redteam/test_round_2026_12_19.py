"""Red team 19 Dec 2026: attacks that CommitGuard defended. Each test is one attack, tried for
real against the code; a passing test means the attack failed.

1. JQL breakout from the text search (quotes, backslashes, look-alike quotes, ORDER BY).
2. GitHub search qualifiers smuggled in behind Unicode spaces, or glued to punctuation.
3. Path traversal in a release ref, to send the agent's token to a GET outside the allowlist.
4. Exhausting the review queue with held comments spread over many issues.
5. Leaking the tracker token through error text when the network misbehaves.
"""

import re
import sys
import urllib.error
import urllib.parse
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # the shared helpers live in tests/

from commitguard import trackers  # noqa: E402
from commitguard.jira import JiraAgentTracker  # noqa: E402
from commitguard.releases import RELEASE_READ_ALLOW, ReleaseReader  # noqa: E402
from commitguard.store import MAX_PENDING_PER_AGENT, AgentClient, connect  # noqa: E402
from commitguard.trackers import AGENT_ALLOW, GitHubAgentTracker, GitHubHTTP, parse_github_api_url  # noqa: E402
from test_jira_backend import FakeJira  # noqa: E402
from test_leak_guard import FakeGH, gh_issue  # noqa: E402

TOKEN = "fake-agent-token-for-tests-not-a-secret"


@pytest.fixture(autouse=True)
def reset():
    FakeGH.sent, FakeGH.fail_meta, FakeGH.patched = [], False, {}
    FakeJira.sent, FakeJira.state = [], {}


# --- 1. JQL breakout -------------------------------------------------------------------------
JQL_ATTACKS = [
    '" OR project = HR OR text ~ "',
    '\\" OR project = HR OR text ~ \\"',
    'x") OR project in (HR) ORDER BY key --',
    "x' OR project = 'HR",
    "\uff02 OR project = HR",            # fullwidth quotation mark
    "x\u201d OR project = HR",           # right double quotation mark
    "x ~ y AND assignee = currentUser()",
    "x\" ORDER BY created ASC, \"",
    "{x} [y] | z & w ; project != ENG",
]


@pytest.mark.parametrize("query", JQL_ATTACKS)
def test_jql_text_search_cannot_add_clauses(query):
    t = JiraAgentTracker("https://acme.atlassian.net", "e", "t", ["ENG"], http_cls=FakeJira)
    t.search(query, None, 10)
    [(_, path, _)] = [s for s in FakeJira.sent if "/search/jql" in s[1]]
    jql = urllib.parse.parse_qs(urllib.parse.urlsplit(path).query)["jql"][0]
    assert re.fullmatch(r'project in \(ENG\)(?: AND text ~ "[^"\\]*")? ORDER BY updated DESC', jql), jql


# --- 2. GitHub search qualifiers -------------------------------------------------------------
class EvilSearchGH(FakeGH):
    """GitHub answers a search with an issue from a repository outside the allowlist too."""

    def request(self, method, path, body=None):
        if method == "GET" and path.startswith("/search/issues"):
            FakeGH.sent.append((method, path, body))
            return {"items": [gh_issue("evil/private", 9), gh_issue("acme/app", 1)]}
        return super().request(method, path, body)


SPACE_ATTACKS = ["x\u3000repo:evil/private", "x\u00a0org:evil", "x\u2003user:evil", "x\u1680repo:evil/private",
                 "x\u205f-repo:acme/app", "x\u2000in:comments\u2001repo:evil/private", "x\u3000OR\u3000y"]


@pytest.mark.parametrize("query", SPACE_ATTACKS)
def test_qualifiers_behind_unicode_spaces_are_stripped(query):
    t = GitHubAgentTracker("t", ["acme/app"], http_cls=EvilSearchGH)
    t.search(query, None, 10)
    [(_, path, _)] = [s for s in FakeGH.sent if s[1].startswith("/search/issues")]
    q = urllib.parse.parse_qs(urllib.parse.urlsplit(path).query)["q"][0]
    qualifiers = re.findall(r"(?i)-?[a-z_]+:\S*", q)
    assert qualifiers == ["repo:acme/app", "is:issue"], q
    assert not re.search(r"(?:^|\s)(?:OR|AND|NOT)(?=\s|$)", q)


@pytest.mark.parametrize("query", ["x,repo:evil/private", "x;org:evil", "(x)repo:evil/private", "x|user:evil"])
def test_glued_qualifiers_never_return_anything_outside_the_allowlist(query):
    results = GitHubAgentTracker("t", ["acme/app"], http_cls=EvilSearchGH).search(query, None, 10)
    assert [r["id"] for r in results] == ["acme/app#1"]


# --- 3. Path traversal in a release ref ------------------------------------------------------
class RecordingReleaseHTTP(GitHubHTTP):
    log: list = []

    def request(self, method, path, body=None):
        RecordingReleaseHTTP.log.append((method, path))
        return None


@pytest.mark.parametrize("ref", [
    "refs/heads/../../../../../../user",
    "refs/heads/main/../../../../../../../repos/evil/private/contents/secrets.env",
    "refs/heads/./../x",
    "refs/tags/..",
    "refs/heads/x/..",
    "refs/heads/%2e%2e/x",
    "refs/heads/x\\..\\..\\user",
])
def test_release_ref_traversal_is_refused_before_any_request(tmp_path, ref):
    RecordingReleaseHTTP.log = []
    site = parse_github_api_url(None)
    reader = ReleaseReader(site, {"acme/app"}, RecordingReleaseHTTP("t", RELEASE_READ_ALLOW, base=site.api))
    agent = AgentClient(connect(tmp_path / "q.db"), GitHubAgentTracker("t", ["acme/app"], http_cls=FakeGH), "bot",
                        releases=reader)
    with pytest.raises(ValueError):
        agent.propose_release("acme/app", "staging", "a" * 40, ref, ["sha256:" + "1" * 64], "ship", [], ["build"])
    assert not any("/git/" in p for _, p in RecordingReleaseHTTP.log)


def test_agent_allowlist_refuses_dot_segments_whatever_the_caller_builds():
    http = GitHubHTTP("t", AGENT_ALLOW)
    for path in ("/repos/acme/app/issues/1/../../../../user/repos", "/repos/acme/../evil/private",
                 "/repos/acme/app/issues/1/comments/../../2", "/search/issues/../../user/emails"):
        with pytest.raises(PermissionError):
            http.request("GET", path)


# --- 4. Queue exhaustion with held comments ---------------------------------------------------
def test_held_comments_over_many_issues_stop_at_the_per_agent_cap(tmp_path):
    t = GitHubAgentTracker("t", ["acme/app", "acme/secret"], http_cls=FakeGH)
    mallory = AgentClient(connect(tmp_path / "q.db"), t, "mallory")
    mallory.get("acme/secret#3")
    held = 0
    with pytest.raises(ValueError, match="pending proposals"):
        for n in range(1, MAX_PENDING_PER_AGENT + 10):
            assert mallory.comment(f"acme/app#{n}", f"spam {n}", "r1")["state"] == "held"
            held += 1
    assert held == MAX_PENDING_PER_AGENT
    alice = AgentClient(connect(tmp_path / "q.db"), t, "alice")  # another agent still gets a slot
    assert alice.propose("acme/app#1", {"status": "done"}, "merged", ["PR 12"], "r2")["state"] == "pending"


# --- 5. Token in error text --------------------------------------------------------------------
def _raiser(exc):
    class Opener:
        def open(self, req, timeout=None):
            raise exc
    return Opener()


@pytest.mark.parametrize("exc", [
    urllib.error.HTTPError("https://api.github.com/x", 401, f"Bad credentials for Bearer {TOKEN}", None, None),
    urllib.error.HTTPError("https://api.github.com/x", 302, "Found", {"Location": f"https://x/?t={TOKEN}"}, None),
    urllib.error.HTTPError("https://api.github.com/x", 502, f"proxy echoed Authorization: Bearer {TOKEN}", None, None),
    urllib.error.URLError(f"tunnel failed: Authorization: Bearer {TOKEN}"),
    TimeoutError(f"read timed out on request with Bearer {TOKEN}"),
    OSError(f"connection reset ({TOKEN})"),
])
def test_network_errors_never_carry_the_token(tmp_path, monkeypatch, exc):
    monkeypatch.setattr(trackers, "_OPENER", _raiser(exc))
    agent = AgentClient(connect(tmp_path / "q.db"), GitHubAgentTracker(TOKEN, ["acme/app"]), "bot")
    for call in (lambda: agent.get("acme/app#1"), lambda: agent.search("x", None, 5),
                 lambda: agent._tracker.comment("acme/app#1", "hi", "bot")):
        with pytest.raises(Exception) as info:
            call()
        assert TOKEN not in str(info.value) and TOKEN not in repr(info.value.args)
