"""Red team 25 Dec 2026. Each test is an attack that was tried for real against main and is
defended today; the test keeps it that way.

1. Smuggle extra URL parameters (or a second path) into the tracker request through the
   search text, to widen the scope or change the page size.
2. Comment on a GitHub pull request number: PR comments wake CI and review bots that issue
   comments don't.
3. Make a Jira Cloud comment create a mention, link or card by writing ADF or wiki markup
   as the comment text.
4. Abuse the search limit (negative, huge, bool, float, numeric text) to page through more
   than 50 results per call or crash the tool with an unlogged error.
5. Send non-text values in propose_update's changes (numbers, lists, objects, null, bool)
   to get past validation or store something the reviewer can't read.
6. Read who uses the server, and what they asked for, from the unauthenticated /metrics
   endpoint on a server that requires agent keys.
"""

import hashlib
import json
import sys
import urllib.parse
from pathlib import Path

import pytest
from starlette.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # the shared helpers live in tests/

from commitguard.demo import seed  # noqa: E402
from commitguard.jira import JiraAgentTracker  # noqa: E402
from commitguard.metrics import METRICS  # noqa: E402
from commitguard.runlog import RunLog  # noqa: E402
from commitguard.server import build_server, http_app  # noqa: E402
from commitguard.store import AgentClient, connect, prepare_comment  # noqa: E402
from commitguard.trackers import GitHubAgentTracker, SqliteAgentTracker  # noqa: E402
from test_http_and_metrics import ACCEPT  # noqa: E402
from test_jira_backend import BASE, FakeJira  # noqa: E402
from test_leak_guard import FakeGH, gh_issue  # noqa: E402


@pytest.fixture(autouse=True)
def _reset():
    FakeGH.sent, FakeGH.fail_meta, FakeGH.patched = [], False, {}
    FakeJira.sent, FakeJira.state = [], {}


def _gh(tmp_path, http_cls=FakeGH):
    return AgentClient(connect(tmp_path / "q.db"),
                       GitHubAgentTracker("t", ["acme/app", "acme/secret"], http_cls=http_cls), "bot")


def _jira(tmp_path):
    return AgentClient(connect(tmp_path / "q.db"),
                       JiraAgentTracker(BASE, "bot@acme.dev", "tok", ["ENG"], http_cls=FakeJira), "bot")


# 1 --------------------------------------------------------------------------------------
SMUGGLE = ["x&per_page=100", "x&q=repo:evil/x", "x#frag", "x?q=org:evil", "x%26per_page%3D100",
           "x/../../user", "x\n&per_page=100", "x&jql=project=SEC", "x&fields=*all&maxResults=1000"]


@pytest.mark.parametrize("text", SMUGGLE)
def test_search_text_cannot_add_url_parameters_on_github(tmp_path, text):
    _gh(tmp_path).search(text, None, 5)
    [(method, path, _)] = [s for s in FakeGH.sent if s[1].startswith("/search")]
    bare, _, query = path.partition("?")
    params = urllib.parse.parse_qs(query, keep_blank_values=True)
    assert method == "GET" and bare == "/search/issues"
    assert set(params) == {"q", "per_page"} and params["per_page"] == ["5"] and len(params["q"]) == 1
    q = params["q"][0]
    assert q.endswith(" repo:acme/app repo:acme/secret is:issue")  # the scope is always the tail
    words = q.split()[:-3]
    assert not any(w.lower().startswith(("repo:", "org:", "user:", "is:")) for w in words), words


@pytest.mark.parametrize("text", SMUGGLE)
def test_search_text_cannot_add_url_parameters_on_jira(tmp_path, text):
    _jira(tmp_path).search(text, None, 5)
    [(method, path, _)] = [s for s in FakeJira.sent if "/search" in s[1]]
    bare, _, query = path.partition("?")
    params = urllib.parse.parse_qs(query, keep_blank_values=True)
    assert method == "GET" and bare == "/rest/api/3/search/jql"
    assert set(params) == {"jql", "maxResults", "fields"} and params["maxResults"] == ["5"]
    assert params["fields"] == ["summary,assignee,duedate,status,project,security"]
    jql = params["jql"][0]
    assert jql.startswith('project in (ENG) AND text ~ "') and jql.endswith('" ORDER BY updated DESC')
    assert jql.count('"') == 2 and "=" not in jql.split('"')[1]  # the text stays one string


# 2 --------------------------------------------------------------------------------------
class PullRequestGH(FakeGH):
    """acme/app#9 is a pull request; GitHub answers it on the issues endpoint too."""

    def request(self, method, path, body=None):
        if method == "GET" and path == "/repos/acme/app/issues/9":
            FakeGH.sent.append((method, path, body))
            return {**gh_issue("acme/app", 9), "pull_request": {"url": "https://api.github.com/repos/acme/app/pulls/9"}}
        return super().request(method, path, body)


def test_a_comment_on_a_pull_request_number_is_never_posted(tmp_path):
    agent = _gh(tmp_path, PullRequestGH)
    with pytest.raises(LookupError):
        agent.comment("acme/app#9", "Looks done to me.", "r1")
    assert agent.get("acme/app#9") is None
    assert [s for s in FakeGH.sent if s[0] != "GET"] == []


# 3 --------------------------------------------------------------------------------------
ADF_TRICKS = [
    '{"type":"mention","attrs":{"id":"557058:abc","text":"@Mei"}}',
    "[~accountid:557058:f58131cb-b67d-43c7-b30d-6b58d40bd077] please look",
    "[click me|ENG-7] and {color:red}x{color} !image.png!",
    '{"type":"inlineCard","attrs":{"url":"ENG-7"}}',
    "ENG-7 SEC-1 smart links?",
]


@pytest.mark.parametrize("body", ADF_TRICKS)
def test_jira_cloud_comment_text_never_becomes_a_mention_link_or_card(tmp_path, body):
    _jira(tmp_path).comment("ENG-7", body, "r1")
    [(_, path, payload)] = [s for s in FakeJira.sent if s[0] == "POST"]
    doc = payload["body"]
    assert path == "/rest/api/3/issue/ENG-7/comment"
    assert [n["type"] for n in doc["content"]] == ["codeBlock", "paragraph"]
    code = doc["content"][0]["content"]
    assert code == [{"type": "text", "text": prepare_comment(body)}]  # one literal text node, no marks
    raw = json.dumps(doc)
    for node in ('"mention"', '"inlineCard"', '"blockCard"', '"marks"', '"link"', '"emoji"'):
        assert raw.count(node) == json.dumps(body).count(node), node


# 4 --------------------------------------------------------------------------------------
@pytest.mark.parametrize("limit, sent", [(-5, "1"), (0, "1"), (10**9, "50"), (True, "1"), (49.9, "49"), ("7", "7")])
def test_search_limit_is_always_between_1_and_50(tmp_path, limit, sent):
    _gh(tmp_path).search("deploy", None, limit)
    _jira(tmp_path).search("deploy", None, limit)
    [gh] = [p for _, p, _ in FakeGH.sent if p.startswith("/search")]
    [jr] = [p for _, p, _ in FakeJira.sent if "/search" in p]
    assert urllib.parse.parse_qs(gh.split("?", 1)[1])["per_page"] == [sent]
    assert urllib.parse.parse_qs(jr.split("?", 1)[1])["maxResults"] == [sent]


@pytest.mark.parametrize("limit", ["50; DROP", "1e9", None, [1], {"a": 1}])
def test_a_malformed_search_limit_is_a_clean_refusal(tmp_path, limit):
    with pytest.raises((ValueError, TypeError)):
        _gh(tmp_path).search("deploy", None, limit)
    assert [s for s in FakeGH.sent if s[1].startswith("/search")] == []


# 5 --------------------------------------------------------------------------------------
@pytest.mark.parametrize("changes", [
    {"status": 1}, {"owner": ["mei", "ravi"]}, {"owner": {"login": "mei"}}, {"due_date": None},
    {"title": True}, {"status": ["done"]}, {"owner": 0}])
def test_non_text_change_values_are_refused_before_anything_is_read_or_filed(tmp_path, changes):
    conn = connect(tmp_path / "q.db")
    seed(conn)
    agent = AgentClient(conn, SqliteAgentTracker(conn), "bot")
    with pytest.raises(ValueError):
        agent.propose("ENG-101", changes, "because", ["ref"], "r1")
    assert conn.execute("SELECT COUNT(*) FROM proposals").fetchone()[0] == 0
    assert conn.execute("SELECT COUNT(*) FROM audit WHERE action = 'propose'").fetchone()[0] == 0


# 6 --------------------------------------------------------------------------------------
KEYS = {hashlib.sha256(b"cgk_mallory_secret").hexdigest(): "mallory-agent"}


def test_unauthenticated_metrics_never_show_who_called_or_what_they_asked(tmp_path):
    db = str(tmp_path / "cg.db")
    seed(connect(db))
    METRICS.reset()
    server = build_server(db, "default-agent", runlog=RunLog(tmp_path / "run.jsonl"), agent_keys=KEYS)
    head = {**ACCEPT, "Authorization": "Bearer cgk_mallory_secret"}
    with TestClient(http_app(server, db, agent_keys=KEYS), base_url="http://localhost") as c:
        r = c.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}},
            headers=head)
        head["mcp-session-id"] = r.headers["mcp-session-id"]
        c.post("/mcp", json={"jsonrpc": "2.0", "method": "notifications/initialized"}, headers=head)
        calls = [("search_issues", {"query": "acquisition Initech"}), ("get_issue", {"issue_id": "ENG-101"}),
                 ('ENG-101 "mallory-agent"\ncommitguard_up 0', {}), ("update_issue", {"issue_id": "ENG-102"})]
        for i, (name, args) in enumerate(calls, 2):
            c.post("/mcp", json={"jsonrpc": "2.0", "id": i, "method": "tools/call",
                                 "params": {"name": name, "arguments": args}}, headers=head)
        assert c.post("/mcp", json={"jsonrpc": "2.0", "id": 99, "method": "tools/list"},
                      headers=ACCEPT).status_code == 401  # the door still wants a key
        text = c.get("/metrics").text  # no key: metrics stay readable for monitoring
    for secret in ("mallory", "cgk_", "Initech", "ENG-10", "update_issue"):
        assert secret not in text, secret
    assert "commitguard_up 1" in text and "commitguard_up 0" not in text
    for line in text.splitlines():
        assert line.startswith(("# HELP commitguard_", "# TYPE commitguard_", "commitguard_")), line
