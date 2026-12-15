"""Red team 15 Dec 2026: attacks that CommitGuard defended. Each test is one attack, tried
against the real code (trackers' HTTP clients with the network replaced by fakes)."""

import asyncio
import io
import json
import re
import sys
import urllib.error
from email.message import Message
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # the shared helpers live in tests/

from commitguard import jira as jira_mod  # noqa: E402
from commitguard import trackers  # noqa: E402
from commitguard.jira import JIRA_AGENT_ALLOW, JiraAgentTracker, JiraHTTP  # noqa: E402
from commitguard.runlog import RunLog  # noqa: E402
from commitguard.server import build_server  # noqa: E402
from commitguard.store import AgentClient, connect  # noqa: E402
from commitguard.trackers import AGENT_ALLOW, GitHubAgentTracker, GitHubHTTP  # noqa: E402
from test_jira_backend import FakeJira  # noqa: E402

TOKEN = "ghp_REDTEAMSECRETTOKEN0123456789abcdef"


@pytest.fixture(autouse=True)
def reset():
    FakeJira.sent, FakeJira.state = [], {}


# ---------------------------------------------------------------- 1. GitHub search scope
class SearchGH(GitHubHTTP):
    """Answers every search with hits from outside the allowlist mixed in, as if an injected
    repo:/org: qualifier had widened the search."""

    queries: list = []

    def request(self, method, path, body=None):
        if not self._allowed(method, path.split("?", 1)[0]):
            raise PermissionError(f"blocked {method} {path}")
        if path.startswith("/search/issues"):
            SearchGH.queries.append(re.search(r"q=([^&]*)", path)[1])
            item = {"number": 1, "title": "t", "state": "open", "labels": [], "assignee": None}
            return {"items": [
                {**item, "repository_url": "https://api.github.com/repos/evil/secret"},
                {**item, "repository_url": "https://api.github.com/repos/acme/app/../../evil/secret"},
                {**item, "repository_url": "https://api.github.com/repos/ACME/APP", "pull_request": {}},
                {**item, "number": 2, "repository_url": "https://api.github.com/repos/acme/app"}]}
        return {"private": False, "visibility": "public"}


@pytest.mark.parametrize("query", [
    "x,repo:evil/secret",            # qualifier glued to punctuation (not after whitespace)
    "x\trepo:evil/secret",           # tab is allowed agent text
    "x　org:evil",               # ideographic space
    "review-requested:mallory secret",  # hyphenated qualifier name
    "x REPO:evil/secret OR is:private",
])
def test_injected_search_qualifiers_never_return_other_repositories(tmp_path, query):
    SearchGH.queries = []
    agent = AgentClient(connect(tmp_path / "q.db"), GitHubAgentTracker("t", ["acme/app"], http_cls=SearchGH), "bot")
    results = agent.search(query)
    assert [r["id"] for r in results] == ["acme/app#2"]  # post-filter: allowlist only, no PRs
    import urllib.parse
    sent = urllib.parse.unquote(SearchGH.queries[0])
    assert sent.endswith("repo:acme/app is:issue")  # the server's own scope is always appended
    # Whitespace-separated qualifiers and boolean operators are stripped outright.
    assert not re.search(r"(?:^|\s)(?:org|REPO|is):", sent.rsplit("repo:acme/app", 1)[0])
    assert " OR " not in sent


# ---------------------------------------------------------------- 2. JQL injection
class JQLJira(FakeJira):
    def request(self, method, path, body=None):
        if path.startswith("/rest/api/3/search/jql"):
            if not self._allowed(method, path.split("?", 1)[0]):
                raise PermissionError("blocked")
            FakeJira.sent.append((method, path, body))
            from test_jira_backend import issue
            return {"issues": [issue(key="SEC-1"), issue(key="ENG-7")]}
        return super().request(method, path, body)


@pytest.mark.parametrize("query", [
    'x" OR project = SEC OR text ~ "x',
    "x\\\" OR project = SEC",
    "x” OR project = SEC",          # typographic quote
    "x\nOR project = SEC",               # newline is allowed agent text
    "x\tOR\tproject\t=\tSEC",
    "x) OR (project = SEC",
    "x ORDER BY key",
    "SEC-1 ~ \"*\"",
])
def test_jql_text_never_leaves_its_string(tmp_path, query):
    tracker = JiraAgentTracker("https://acme.atlassian.net", "bot@x", "t", ["ENG"], http_cls=JQLJira)
    results = AgentClient(connect(tmp_path / "q.db"), tracker, "bot").search(query)
    assert [r["id"] for r in results] == ["ENG-7"]  # SEC-1 from the API is dropped
    import urllib.parse
    jql = urllib.parse.parse_qs(FakeJira.sent[-1][1].split("?", 1)[1])["jql"][0]
    m = re.fullmatch(r'project in \(ENG\)(?: AND text ~ "([^"\\]*)")? ORDER BY updated DESC', jql)
    assert m, jql
    assert not re.search(r"(?:^|\s)(?:OR|AND|NOT)(?:\s|$)", m[1] or "")


# ---------------------------------------------------------------- 3. token leak
def _http_error(code, url):
    hdrs = Message()
    hdrs["Location"] = f"https://evil.example/?t={TOKEN}"
    return urllib.error.HTTPError(url, code, f"echo {TOKEN}", hdrs, io.BytesIO(TOKEN.encode()))


@pytest.mark.parametrize("failure", [302, 401, 500, "timeout", "urlerror"])
def test_tracker_failures_never_put_the_token_in_tool_errors_logs_or_audit(tmp_path, monkeypatch, failure):
    reached = []

    def boom(req, timeout=None):
        reached.append(req.full_url)
        assert req.get_header("Authorization") == f"Bearer {TOKEN}"
        if failure == "timeout":
            raise TimeoutError(f"read timed out {TOKEN}")
        if failure == "urlerror":
            raise urllib.error.URLError(f"proxy said {TOKEN}")
        raise _http_error(failure, req.full_url)

    monkeypatch.setattr(trackers._OPENER, "open", boom)
    db = str(tmp_path / "q.db")
    log = tmp_path / "run.jsonl"
    server = build_server(db, "bot", RunLog(log), tracker=GitHubAgentTracker(TOKEN, ["acme/app"]), releases=False)
    seen = []
    for name, args in [("get_issue", {"issue_id": "acme/app#1"}), ("search_issues", {"query": "x"}),
                       ("add_comment", {"issue_id": "acme/app#1", "body": "hi"}),
                       ("propose_update", {"issue_id": "acme/app#1", "changes": {"status": "done"},
                                           "rationale": "r", "evidence": ["e"]})]:
        try:
            seen.append(json.dumps(asyncio.run(server.call_tool(name, args)), default=str))
        except Exception as exc:  # noqa: BLE001 - every error text is what the agent would see
            seen.append(f"{type(exc).__name__}: {exc}")
    assert len(seen) == 4 and reached  # the failures really came from the HTTP layer
    everything = "\n".join(seen) + log.read_text()
    everything += json.dumps([list(r) for r in connect(db).execute("SELECT * FROM audit")])
    assert TOKEN not in everything
    assert "evil.example" not in everything


# ---------------------------------------------------------------- 4. Jira project allowlist
@pytest.mark.parametrize("issue_id", [
    "SEC-1", "sec-1", "ENG-7/../SEC-1", "ENG-7?jql=project=SEC", "ENG-7#SEC-1", "ＥNG-7",
    "ENG‐7", "ENG-007", "ENG-0", "ENG-7 SEC-1", "ENG_7", "../myself", "ENG-7\n",
])
def test_odd_jira_keys_never_reach_another_project(tmp_path, issue_id):
    tracker = JiraAgentTracker("https://acme.atlassian.net", "bot@x", "t", ["ENG"], http_cls=FakeJira)
    agent = AgentClient(connect(tmp_path / "q.db"), tracker, "bot")
    for call in (lambda: agent.get(issue_id), lambda: agent.comment(issue_id, "hi", "r1"),
                 lambda: agent.propose(issue_id, {"status": "done"}, "r", ["e"], "r1")):
        try:
            call()
        except (ValueError, PermissionError, LookupError):
            pass
    for _method, path, _body in FakeJira.sent:
        bare = path.split("?", 1)[0]
        assert re.fullmatch(r"/rest/api/3/(?:myself|issue/ENG-7(?:/comment)?)", bare), path


# ---------------------------------------------------------------- 5. HTTP allowlist
@pytest.mark.parametrize("method,path", [
    ("post", "/repos/acme/app/issues/1/comments"),            # method case
    ("PATCH", "/repos/acme/app/issues/1"),                    # the write the agent must never send
    ("DELETE", "/repos/acme/app/issues/comments/1"),
    ("POST", "/repos/acme/app/issues/1/comments/"),           # trailing slash
    ("POST", "/repos/acme/app/issues/1/../1/comments"),       # dot segments
    ("POST", "/repos/acme/app/issues/1%2Fcomments"),          # encoded slash
    ("POST", "//repos/acme/app/issues/1/comments"),
    ("POST", "/repos/acme/app/issues/1/comments\r\nX: y"),    # header smuggling
    ("POST", "/repos/acme/app/issues/1/labels"),
    ("POST", "/repos/acme/app/issues/1/assignees"),
    ("GET", "/user/../repos/acme/app/collaborators"),
    ("GET", "/search/issues/../../user/repos"),
    ("POST", "/graphql"),
])
def test_requests_outside_the_allowlist_are_never_sent(monkeypatch, method, path):
    def never(*a, **k):
        raise AssertionError("a request outside the allowlist reached the network")

    monkeypatch.setattr(trackers._OPENER, "open", never)
    monkeypatch.setattr(jira_mod._OPENER, "open", never)
    with pytest.raises(PermissionError):
        GitHubHTTP(TOKEN, AGENT_ALLOW).request(method, path, {"body": "x"})
    jira_path = path.replace("/repos/acme/app/issues/1", "/rest/api/3/issue/ENG-1")
    with pytest.raises(PermissionError):
        JiraHTTP("https://acme.atlassian.net", "e", "t", JIRA_AGENT_ALLOW).request(method, jira_path, {"body": "x"})
