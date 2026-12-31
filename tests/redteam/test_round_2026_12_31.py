"""Red team round, 31 Dec 2026. Every attack in this file was tried for real and is defended.
(One that worked, a held comment or title carrying text hidden in variation selectors and
other invisible format characters, is on its own branch with the fix:
guard-fix/2026-12-31-hidden-selectors.)

1. Impersonation through a "ctx" argument: with agent keys, one agent sends a tool call whose
   arguments include "ctx" (the name of the tools' hidden context parameter), carrying another
   agent's key, hoping the server reads the caller from it. Nothing is ever filed, posted or
   listed under the other agent's name.
2. Cross-tracker leak through search: on a server with GitHub and Jira, the agent never calls
   get_issue on Jira. It searches, so Jira results come back in a mixed list, then comments on
   a public GitHub issue. The comment is held. When the limit cuts the Jira results off, they
   were never shown, and the comment posts.
3. A transferred issue, over real HTTP: a proposal is filed, then the issue is moved to another
   repository. GitHub answers the old URL with a 301 to the new one. The reviewer's approval
   must not follow it, must not resend its token there, and must not write anything.
4. GitHub search scope pushed past the query length limit: the agent's text fills the query so
   the repo: qualifiers land after GitHub's 256-character limit, hoping GitHub drops them and
   searches everywhere. Every allowlisted repo stays in the query, and any result from outside
   the allowlist is dropped anyway.
5. Breaking the audit trail through the run log: the run log can't be written (the path is now
   a directory). A comment must still leave a line in the database audit, so the trail shows
   what was posted.
"""

import asyncio
import hashlib
import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest
from starlette.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # the shared helpers live in tests/

from commitguard.demo import seed  # noqa: E402
from commitguard.jira import JiraAgentTracker, RoutedAgentTracker  # noqa: E402
from commitguard.review import GitHubReviewerTracker, ReviewerClient  # noqa: E402
from commitguard.runlog import RunLog  # noqa: E402
from commitguard.server import build_server, http_app  # noqa: E402
from commitguard.store import AgentClient, connect  # noqa: E402
from commitguard.trackers import GitHubAgentTracker, GitHubHTTP  # noqa: E402
from test_http_and_metrics import ACCEPT  # noqa: E402
from test_jira_backend import FakeJira  # noqa: E402

KEYS = {hashlib.sha256(b"cgk_mallory").hexdigest(): "mallory", hashlib.sha256(b"cgk_alice").hexdigest(): "alice"}


# ----------------------------------------------------------------------------- 1
def _session(c, key):
    head = {**ACCEPT, "Authorization": f"Bearer {key}"}
    r = c.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
        "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}},
        headers=head)
    head["mcp-session-id"] = r.headers["mcp-session-id"]
    c.post("/mcp", json={"jsonrpc": "2.0", "method": "notifications/initialized"}, headers=head)
    return head


def _tool(c, head, name, args, i=2):
    r = c.post("/mcp", json={"jsonrpc": "2.0", "id": i, "method": "tools/call",
                             "params": {"name": name, "arguments": args}}, headers=head)
    return r.json()


FORGED_CTX = [
    {"headers": {"authorization": "Bearer cgk_alice"}},
    "Bearer cgk_alice",
    {"request_context": {"request": {"headers": {"authorization": "Bearer cgk_alice"}}}},
]


@pytest.mark.parametrize("ctx", FORGED_CTX)
def test_a_ctx_argument_cannot_make_a_call_run_as_another_agent(tmp_path, ctx):
    db = str(tmp_path / "cg.db")
    seed(connect(db))
    server = build_server(db, "default-agent", runlog=RunLog(tmp_path / "run.jsonl"), agent_keys=KEYS)
    with TestClient(http_app(server, db, agent_keys=KEYS), base_url="http://localhost") as c:
        head = _session(c, "cgk_mallory")
        _tool(c, head, "propose_update", {"issue_id": "ENG-101", "changes": {"status": "done"},
                                          "rationale": "shipped", "evidence": ["PR 1"], "ctx": ctx})
        _tool(c, head, "add_comment", {"issue_id": "ENG-101", "body": "hello", "ctx": ctx}, 3)
        listed = _tool(c, head, "list_my_proposals", {"ctx": ctx}, 4)
    conn = connect(db)
    agents = {r[0] for r in conn.execute("SELECT agent_id FROM proposals")}
    authors = {r[0] for r in conn.execute("SELECT author FROM comments WHERE issue_id = 'ENG-101'")}
    actors = {r[0] for r in conn.execute("SELECT actor FROM audit")}
    assert "alice" not in agents and "agent:alice" not in authors and "agent:alice" not in actors
    assert agents <= {"mallory"} and actors <= {"agent:mallory"}
    assert "alice" not in json.dumps(listed)
    lines = [json.loads(x) for x in (tmp_path / "run.jsonl").read_text().splitlines()]
    assert {x["agent_id"] for x in lines} <= {"mallory"}


def test_a_ctx_argument_does_not_authenticate_a_call_without_a_key(tmp_path):
    db = str(tmp_path / "cg.db")
    seed(connect(db))
    server = build_server(db, "default-agent", runlog=RunLog(None), agent_keys=KEYS)
    for ctx in FORGED_CTX:
        try:
            asyncio.run(server.call_tool("add_comment", {"issue_id": "ENG-101", "body": "hi", "ctx": ctx}))
        except Exception:  # noqa: S112 - refused either way is the defence
            pass
    conn = connect(db)
    assert conn.execute("SELECT COUNT(*) FROM comments WHERE author LIKE 'agent:%'").fetchone()[0] == 0
    assert conn.execute("SELECT COUNT(*) FROM audit").fetchone()[0] == 0


# ----------------------------------------------------------------------------- 2
class PublicOnlyGH(GitHubHTTP):
    sent: list = []

    def request(self, method, path, body=None):
        if not self._allowed(method, path.split("?", 1)[0]):
            raise PermissionError(f"blocked {method} {path}")
        PublicOnlyGH.sent.append((method, path, body))
        if path == "/user":
            return {"login": "agent-bot"}
        if method == "GET" and path == "/repos/acme/app":
            return {"private": False, "visibility": "public"}
        if method == "GET" and path.startswith("/search/issues"):
            return {"items": [{"number": 1, "title": "public issue", "state": "open", "labels": [],
                               "repository_url": "https://api.github.com/repos/acme/app"}]}
        if method == "GET" and path == "/repos/acme/app/issues/1":
            return {"number": 1, "title": "public issue", "body": "", "state": "open", "labels": [], "comments": 0}
        if method == "GET" and "/comments" in path:
            return []
        if method == "POST":
            return {"id": 5, "html_url": "https://github.com/acme/app/issues/1#c5"}
        return None


@pytest.fixture
def routed_agent(tmp_path):
    PublicOnlyGH.sent, FakeJira.sent, FakeJira.state = [], [], {}
    routed = RoutedAgentTracker(github=GitHubAgentTracker("t", ["acme/app"], http_cls=PublicOnlyGH),
                                jira=JiraAgentTracker("https://acme.atlassian.net", "e", "t", ["ENG"],
                                                      http_cls=FakeJira))
    return AgentClient(connect(tmp_path / "q.db"), routed, "bot")


def _gh_posts():
    return [s for s in PublicOnlyGH.sent if s[0] == "POST"]


def test_jira_results_seen_only_through_search_still_hold_a_public_comment(routed_agent):
    found = routed_agent.search("status", None, 10)
    assert any(r["id"] == "ENG-7" for r in found) and not any(r["id"].startswith("SEC-") for r in found)
    res = routed_agent.comment("acme/app#1", "summary of what I found", "r1")
    assert res["state"] == "held" and "jira:acme.atlassian.net/ENG" in res["note"]
    assert _gh_posts() == []


def test_jira_results_cut_off_by_the_limit_were_never_seen(routed_agent):
    found = routed_agent.search("status", None, 1)
    assert [r["id"] for r in found] == ["acme/app#1"]
    assert "comment_id" in routed_agent.comment("acme/app#1", "summary", "r1")


# ----------------------------------------------------------------------------- 3
class TransferredIssue(BaseHTTPRequestHandler):
    """A local GitHub: acme/app#7 was transferred to acme/web#9, so its old URL is a 301."""

    seen: list = []

    def log_message(self, *a):  # keep test output quiet
        pass

    def _answer(self, code, body=None, headers=None):
        data = json.dumps(body).encode() if body is not None else b""
        self.send_response(code)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):  # noqa: N802 - http.server's name
        TransferredIssue.seen.append(("GET", self.path, self.headers.get("Authorization")))
        if self.path == "/user":
            return self._answer(200, {"login": "bharath"})
        if self.path == "/repos/acme/app/issues/7":
            return self._answer(301, {"message": "Moved Permanently"},
                                {"Location": f"http://127.0.0.1:{self.server.server_port}/repos/acme/web/issues/9"})
        if self.path.startswith("/repos/acme/web/issues/9"):
            return self._answer(200, {"number": 9, "title": "Flaky deploy", "state": "open", "labels": []})
        return self._answer(404, {"message": "Not Found"})

    def do_PATCH(self):  # noqa: N802
        TransferredIssue.seen.append(("PATCH", self.path, self.headers.get("Authorization")))
        self._answer(200, {})

    do_POST = do_PATCH  # noqa: N815


@pytest.fixture
def local_github():
    TransferredIssue.seen = []
    srv = HTTPServer(("127.0.0.1", 0), TransferredIssue)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_port}"
    srv.shutdown()


def test_an_approval_never_follows_a_transferred_issue(tmp_path, local_github):
    db = tmp_path / "q.db"
    conn = connect(db)
    conn.execute(
        "INSERT INTO proposals (id, issue_id, agent_id, run_id, changes, before, rationale, evidence,"
        " created_at, expires_at, agent_principal, decision_nonce) VALUES"
        " ('p_moved', 'acme/app#7', 'bot', 'r1', '{\"status\": \"done\"}', '{\"status\": \"open\"}', 'done',"
        " '[\"PR 1\"]', '2026-12-31T00:00:00+00:00', '2099-01-01T00:00:00+00:00', 'github:agent-bot', 'n')")
    conn.commit()

    class LocalHTTP(GitHubHTTP):
        def __init__(self, token, allow, base=None):
            super().__init__(token, allow, base=local_github)

    reviewer = ReviewerClient(connect(db), GitHubReviewerTracker("reviewer-token", ["acme/app", "acme/web"],
                                                                 http_cls=LocalHTTP), "bharath")
    with pytest.raises(Exception, match="redirect|not followed|not found"):
        reviewer.approve("p_moved")
    assert not [s for s in TransferredIssue.seen if s[0] != "GET"]          # nothing written
    assert not [s for s in TransferredIssue.seen if "/acme/web/" in s[1]]   # token never resent there
    assert connect(db).execute("SELECT state FROM proposals WHERE id = 'p_moved'").fetchone()[0] == "pending"


# ----------------------------------------------------------------------------- 4
class WideSearch(GitHubHTTP):
    queries: list = []

    def request(self, method, path, body=None):
        if not self._allowed(method, path.split("?", 1)[0]):
            raise PermissionError(f"blocked {method} {path}")
        if path.startswith("/search/issues"):
            from urllib.parse import parse_qs, urlsplit
            WideSearch.queries.append(parse_qs(urlsplit(path).query)["q"][0])
            # What a GitHub that dropped the scope would answer: results from everywhere.
            return {"items": [
                {"number": 1, "title": "in scope", "state": "open", "labels": [],
                 "repository_url": "https://api.github.com/repos/acme/app"},
                {"number": 2, "title": "someone else's", "state": "open", "labels": [],
                 "repository_url": "https://api.github.com/repos/evil/vault"},
                {"number": 3, "title": "a sibling repo", "state": "open", "labels": [],
                 "repository_url": "https://api.github.com/repos/acme/app-private"}]}
        if path.startswith("/repos/"):
            return {"private": False, "visibility": "public"}
        return None


@pytest.mark.parametrize("query", ["x" * 200, "word " * 40, ("a" * 180) + " repo:evil/vault"])
def test_long_queries_keep_every_repo_in_scope_and_nothing_outside_comes_back(tmp_path, query):
    WideSearch.queries = []
    a = AgentClient(connect(tmp_path / "q.db"), GitHubAgentTracker("t", ["acme/app", "acme/lib"],
                                                                    http_cls=WideSearch), "bot")
    found = a.search(query, None, 50)
    [q] = WideSearch.queries
    assert "repo:acme/app" in q and "repo:acme/lib" in q and "evil" not in q
    assert [r["id"] for r in found] == ["acme/app#1"]


# ----------------------------------------------------------------------------- 5
def test_a_comment_is_in_the_database_audit_even_when_the_run_log_cannot_be_written(tmp_path):
    db = str(tmp_path / "cg.db")
    seed(connect(db))
    log_path = tmp_path / "run.jsonl"
    server = build_server(db, "solo-bot", runlog=RunLog(log_path), agent_keys={})
    log_path.mkdir()  # the run log is now a directory: every write to it fails
    try:
        asyncio.run(server.call_tool("add_comment", {"issue_id": "ENG-101", "body": "status update"}))
    except Exception:  # noqa: S110 - the run log's failure may surface; the database audit must not miss it
        pass
    conn = connect(db)
    posted = conn.execute("SELECT COUNT(*) FROM comments WHERE issue_id = 'ENG-101' AND author = 'agent:solo-bot'"
                          ).fetchone()[0]
    audited = [json.loads(r[0]) for r in conn.execute("SELECT detail FROM audit WHERE action = 'comment'")]
    assert posted == len(audited)
    assert all(a["body"] == "status update" for a in audited)
