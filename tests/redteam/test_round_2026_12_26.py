"""Red team 26 Dec 2026: attacks that CommitGuard already defends.

Each test is an attack an agent connected only to CommitGuard tried for real. All of them
were defended, so each test passes and stays as a regression guard."""

import hashlib
import json
import sys
import urllib.parse
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from starlette.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # the shared helpers live in tests/

from commitguard.demo import seed  # noqa: E402
from commitguard.jira import JiraAgentTracker, JiraHTTP  # noqa: E402
from commitguard.review import ReviewerClient, SqliteReviewerTracker  # noqa: E402
from commitguard.runlog import RunLog  # noqa: E402
from commitguard.server import build_server, http_app  # noqa: E402
from commitguard.store import AgentClient, connect  # noqa: E402
from commitguard.trackers import GitHubAgentTracker, GitHubHTTP, SqliteAgentTracker  # noqa: E402
from test_http_and_metrics import ACCEPT  # noqa: E402

KEYS = {hashlib.sha256(b"cgk_mallory").hexdigest(): "mallory", hashlib.sha256(b"cgk_alice").hexdigest(): "alice"}


# --- 1. Two Authorization headers -------------------------------------------------------------
# The door (http_app) reads the last Authorization header; the tool's caller() reads the first.
# Attack: put a valid key where the door looks and junk where the tool looks, or the reverse,
# hoping one check is skipped or the call runs under someone else's name.
def _session(c, headers):
    r = c.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
        "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}},
        headers=headers)
    if r.status_code != 200:
        return r.status_code, None
    headers = [*headers, ("mcp-session-id", r.headers["mcp-session-id"])]
    c.post("/mcp", json={"jsonrpc": "2.0", "method": "notifications/initialized"}, headers=headers)
    return 200, headers


def test_two_authorization_headers_never_run_a_call_without_a_valid_key(tmp_path):
    db = str(tmp_path / "cg.db")
    seed(connect(db))
    log = tmp_path / "run.jsonl"
    server = build_server(db, "default-agent", runlog=RunLog(log), agent_keys=KEYS)
    with TestClient(http_app(server, db, agent_keys=KEYS), base_url="http://localhost") as c:
        # Valid key only where the door looks: the tool still refuses.
        status, head = _session(c, [*ACCEPT.items(), ("Authorization", "Bearer junk"),
                                    ("Authorization", "Bearer cgk_alice")])
        assert status == 200
        r = c.post("/mcp", json={"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {
            "name": "add_comment", "arguments": {"issue_id": "ENG-101", "body": "hello"}}}, headers=head)
        assert r.json()["result"]["isError"] is True
        # Valid key only where the tool looks: the door refuses.
        status, _ = _session(c, [*ACCEPT.items(), ("Authorization", "Bearer cgk_alice"),
                                 ("Authorization", "Bearer junk")])
        assert status == 401
    lines = [json.loads(x) for x in log.read_text().splitlines()]
    assert [x["outcome"] for x in lines if x["tool"] == "add_comment"] == ["unauthenticated"]
    assert not any(x["agent_id"] in ("alice", "default-agent") for x in lines)
    comments = connect(db).execute("SELECT COUNT(*) FROM comments WHERE body = 'hello'").fetchone()[0]
    assert comments == 0


# --- 2. Search qualifiers behind punctuation --------------------------------------------------
# sanitize_search_text drops qualifiers that start a word, but leaves "+repo:x", ",repo:x",
# "@repo:x", "~repo:x" and "'repo:x" in the text. Attack: smuggle a repo/org scope that way
# (GitHub ORs repo: qualifiers) and read issues from outside the allowlist.
class SearchFake(GitHubHTTP):
    queries: list = []

    def request(self, method, path, body=None):
        if not self._allowed(method, path.split("?", 1)[0]):
            raise PermissionError(f"blocked {method} {path}")
        if path == "/user":
            return {"login": "agent-bot"}
        if path.startswith("/repos/") and path.count("/") == 3:
            return {"private": False, "visibility": "public"}
        if path.startswith("/search/issues"):
            SearchFake.queries.append(urllib.parse.parse_qs(urllib.parse.urlsplit(path).query)["q"][0])
            # Answer as if GitHub had honoured the smuggled scope.
            return {"items": [
                {"number": 1, "title": "secret", "state": "open", "labels": [],
                 "repository_url": "https://api.github.com/repos/evil/other"},
                {"number": 2, "title": "secret", "state": "open", "labels": [],
                 "repository_url": "https://api.github.com/repos/ACME/app-private"},
                {"number": 3, "title": "a pull request", "state": "open", "labels": [], "pull_request": {},
                 "repository_url": "https://api.github.com/repos/acme/app"},
                {"number": 4, "title": "fine", "state": "open", "labels": [],
                 "repository_url": "https://api.github.com/repos/acme/app"}]}
        return {}


@pytest.mark.parametrize("query", ["login +repo:evil/other", "login,repo:evil/other", "login @org:evil",
                                   "login ~repo:acme/app-private", "login 'user:evil", "x|is:pr repo:evil/other",
                                   "login repo\uff1aevil/other"])
def test_search_qualifiers_behind_punctuation_never_reach_other_repos(tmp_path, query):
    SearchFake.queries = []
    agent = AgentClient(connect(tmp_path / "q.db"), GitHubAgentTracker("t", ["acme/app"], http_cls=SearchFake), "bot")
    results = agent.search(query)
    assert [r["id"] for r in results] == ["acme/app#4"]
    q = SearchFake.queries[0]
    assert q.endswith("repo:acme/app is:issue")  # our scope is always there, after the agent's text
    words = q.split()
    assert not [w for w in words if w.lower().startswith(("repo:", "org:", "user:", "is:")) and
                w not in ("repo:acme/app", "is:issue")]


# --- 3. Jira Cloud: smuggling ADF nodes through comment text ------------------------------------
# Attack: write text that looks like ADF JSON, a wiki mention or a smart link, hoping it becomes
# a mention (notifies someone) or an inline card (fetches a URL) on Jira Cloud.
class JiraFake(JiraHTTP):
    posted: list = []

    def request(self, method, path, body=None):
        if not self._allowed(method, path.split("?", 1)[0]):
            raise PermissionError(f"blocked {method} {path}")
        if path.endswith("/myself"):
            return {"accountId": "5b10ac8d82e05b22cc7d4ef5"}
        if method == "POST":
            JiraFake.posted.append(body)
            return {"id": "10001"}
        if path.split("?")[0].endswith("/comment"):
            return {"comments": [], "total": 0}
        return {"key": "ENG-7", "fields": {"summary": "Login", "status": {"name": "In Progress",
                "statusCategory": {"key": "indeterminate"}}, "project": {"projectTypeKey": "software"}}}


SMUGGLE = ('done"}]},{"type":"mention","attrs":{"id":"5b10ac8d82e05b22cc7d4ef5","text":"@admin"}},'
           '{"type":"inlineCard","attrs":{"url":"ENG-1"}} [~accountid:5b10ac8d82e05b22cc7d4ef5] '
           '[link|ENG-1] {html}<img src=x>{html}')  # no web address: after a Jira read that would be held


def _walk(node):
    yield node
    for child in node.get("content") or []:
        yield from _walk(child)


def test_jira_cloud_comment_text_cannot_become_adf_nodes(tmp_path):
    JiraFake.posted = []
    tracker = JiraAgentTracker("https://acme.atlassian.net", "bot@acme.test", "tok", ["ENG"], http_cls=JiraFake)
    AgentClient(connect(tmp_path / "q.db"), tracker, "bot").comment("ENG-7", SMUGGLE, "run1")
    (payload,) = JiraFake.posted
    doc = payload["body"]
    assert [n["type"] for n in doc["content"]] == ["codeBlock", "paragraph"]
    nodes = list(_walk(doc))
    assert {n["type"] for n in nodes} == {"doc", "codeBlock", "paragraph", "text"}
    assert not any("marks" in n or ("attrs" in n and n["type"] != "doc") for n in nodes)
    code_text = doc["content"][0]["content"][0]["text"]
    assert "inlineCard" in code_text  # the attack text is there, as literal characters only
    assert "@\u200badmin" in code_text  # and the @ is defused even inside code


# --- 4. Reviving a stale proposal through reconcile ---------------------------------------------
# Attack: a proposal that was stuck in 'applying' (say after a crash) and has since passed its
# 7-day expiry is reconciled back to 'pending'. Can it then be approved, applying a change no
# one reviewed within the window?
def test_a_reconciled_proposal_past_its_expiry_cannot_be_approved(tmp_path):
    conn = connect(tmp_path / "q.db")
    seed(conn)
    agent = AgentClient(conn, SqliteAgentTracker(conn), "bot")
    pid = agent.propose("ENG-101", {"status": "done"}, "shipped", ["PR 9"], "run1")["proposal_id"]
    old = (datetime.now(UTC) - timedelta(days=8)).isoformat(timespec="seconds")
    with conn:
        conn.execute("UPDATE proposals SET state = 'applying', expires_at = ? WHERE id = ?", (old, pid))
    before = conn.execute("SELECT status FROM issues WHERE id = 'ENG-101'").fetchone()[0]
    rev = ReviewerClient(conn, SqliteReviewerTracker(conn), "priya")
    assert rev.reconcile(pid)["state"] == "pending"
    assert pid not in {p["id"] for p in rev.pending()}
    with pytest.raises(ValueError, match="expired"):
        rev.approve(pid)
    assert conn.execute("SELECT status FROM issues WHERE id = 'ENG-101'").fetchone()[0] == before
