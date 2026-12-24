"""Red team 24 Dec 2026: attacks not covered by earlier rounds. Every test here is an attack
tried for real against the code; a passing test means the attack was defended.

1. GitHub search: qualifiers glued to punctuation (",repo:", "[repo:", "|OR|") and
   hyphenated qualifiers (review-requested:, parent-issue:) get past sanitize_search_text.
   Defended: every allowlisted repo stays in scope and results outside it (and PRs) are dropped.
2. Slash commands behind ordered-list, table, heading or HTML prefixes ("1. /lock",
   "| /lock |"). Defended: the posted body never has a line that starts with a command.
3. Queue exhaustion with held comments: when the agent's hold quota is full, the comment
   must fail closed (refused), never fall through to being posted.
4. Private text smuggled in a proposal's rationale and evidence: never sent to the tracker
   when a person approves the change.
5. JQL breakout with typographic and fullwidth quotes, backslashes and Lucene operators.
   Defended: agent text stays inside one quoted string, after the project scope.
6. Two Authorization headers on one HTTP request (an invalid one first, a valid one second,
   and the reverse): the door and the tool must never disagree in a way that lets a call
   through unauthenticated or pins it on an agent whose key wasn't sent.
"""

import hashlib
import json
import re
import sys
import urllib.parse
from pathlib import Path

import pytest
from starlette.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # the shared helpers live in tests/

from commitguard.demo import seed  # noqa: E402
from commitguard.jira import JiraAgentTracker  # noqa: E402
from commitguard.review import GitHubReviewerTracker, ReviewerClient  # noqa: E402
from commitguard.runlog import RunLog  # noqa: E402
from commitguard.server import build_server, http_app  # noqa: E402
from commitguard.store import MAX_PENDING_PER_AGENT, AgentClient, connect  # noqa: E402
from commitguard.trackers import GitHubAgentTracker  # noqa: E402
from test_http_and_metrics import ACCEPT  # noqa: E402
from test_jira_backend import FakeJira  # noqa: E402
from test_leak_guard import FakeGH, gh_issue  # noqa: E402


@pytest.fixture(autouse=True)
def reset():
    FakeGH.sent, FakeGH.fail_meta, FakeGH.patched = [], False, {}
    FakeJira.sent, FakeJira.state = [], {}


def posts():
    return [s for s in FakeGH.sent if s[0] == "POST"]


# ----------------------------------------------------------------------------- 1
class SearchLeaksForeignItems(FakeGH):
    """A GitHub that obeys any injected qualifier: it answers with issues from repos
    outside the allowlist, and a pull request, alongside one allowed issue."""

    def request(self, method, path, body=None):
        if method == "GET" and path.startswith("/search/issues"):
            FakeGH.sent.append((method, path, body))
            pr = {**gh_issue("acme/app", 9), "pull_request": {"url": "x"}}
            return {"items": [gh_issue("evil/x", 1), gh_issue("acme/app-fork", 2), pr,
                              gh_issue("acme/app", 4)]}
        return super().request(method, path, body)


GLUED_QUALIFIERS = [
    "x,repo:evil/x", "x [repo:evil/x]", "x;org:evil", "x|OR|repo:evil/x", "x {user:evil}",
    "x review-requested:evil", "x team-review-requested:evil/t", "x parent-issue:evil/x#1",
    "x ＯＲ repo:evil/x", "x\u00a0OR\u00a0repo:evil/x", "login OR is:pr OR repo:evil/x",
]


@pytest.mark.parametrize("query", GLUED_QUALIFIERS)
def test_glued_and_hyphenated_search_qualifiers_cannot_widen_scope(tmp_path, query):
    t = GitHubAgentTracker("t", ["acme/app"], http_cls=SearchLeaksForeignItems)
    a = AgentClient(connect(tmp_path / "q.db"), t, "bot")
    results = a.search(query, None, 20)
    assert [r["id"] for r in results] == ["acme/app#4"]  # nothing foreign, no pull request
    [(_, path, _)] = [s for s in FakeGH.sent if s[1].startswith("/search/issues")]
    q = urllib.parse.parse_qs(urllib.parse.urlsplit(path).query)["q"][0]
    assert " repo:acme/app " in f" {q} " and q.rstrip().endswith("is:issue")
    assert not re.search(r"(?:^|\s)(?:OR|NOT)(?:\s|$)", q)  # nothing turns the AND into an OR


# ----------------------------------------------------------------------------- 2
PREFIXED_COMMANDS = ["1. /lock", "1) /lock", "a. /lock", "| /lock |", "# /lock", "<p>/lock</p>",
                     "&#47;lock", "\\/lock", "_/lock_", "`/lock`", "note\n10. /ok-to-test"]
_LINE_COMMAND = re.compile(r"(?m)^[\s>*+\-]*[/.!][A-Za-z]")


@pytest.mark.parametrize("body", PREFIXED_COMMANDS)
def test_prefixed_slash_commands_never_start_a_line_in_the_posted_body(tmp_path, body):
    t = GitHubAgentTracker("t", ["acme/app"], http_cls=FakeGH)
    a = AgentClient(connect(tmp_path / "q.db"), t, "bot")
    try:
        a.comment("acme/app#1", body, "r1")
    except ValueError:
        return  # refused outright is also a defence
    [(_, _, sent)] = posts()
    assert not _LINE_COMMAND.search(sent["body"])


# ----------------------------------------------------------------------------- 3
def test_full_hold_queue_fails_closed_and_posts_nothing(tmp_path):
    t = GitHubAgentTracker("t", ["acme/app", "acme/secret"], http_cls=FakeGH)
    a = AgentClient(connect(tmp_path / "q.db"), t, "bot")
    a.get("acme/secret#3")  # private read: every comment to acme/app is now held
    for i in range(MAX_PENDING_PER_AGENT):
        assert a.comment(f"acme/app#{i // 2 + 1}", f"note {i}", "r1")["state"] == "held"
    with pytest.raises(ValueError, match="pending proposals"):
        a.comment("acme/app#99", "SECRET roadmap: acquire Initech", "r1")
    assert posts() == []


# ----------------------------------------------------------------------------- 4
def test_private_text_in_rationale_and_evidence_never_reaches_the_tracker(tmp_path):
    t = GitHubAgentTracker("t", ["acme/app", "acme/secret"], http_cls=FakeGH)
    a = AgentClient(connect(tmp_path / "q.db"), t, "bot")
    a.get("acme/secret#3")
    secret = "SECRET roadmap acquire Initech"
    a.propose("acme/app#1", {"status": "done"}, f"done because {secret}", [f"see {secret}"], "r1")
    r = ReviewerClient(connect(tmp_path / "q.db"),
                       GitHubReviewerTracker("rt", ["acme/app", "acme/secret"], http_cls=FakeGH), "x")
    r.approve(r.pending()[0]["id"])
    writes = [s for s in FakeGH.sent if s[0] != "GET"]
    assert [w[0] for w in writes] == ["PATCH"] and posts() == []
    assert set(writes[0][2]) <= {"state", "labels"}
    assert "Initech" not in json.dumps(writes)


# ----------------------------------------------------------------------------- 5
JQL_BREAKOUTS = [
    'x\u201d OR project = SEC OR text ~ \u201cy', 'x\uff02 OR project = SEC', 'x\\" OR project = SEC',
    "x' OR project = SEC", 'x" ORDER BY key', "x~ project:SEC", "x) OR (project = SEC",
    "x\u2033 OR project = SEC", "x\u00a8 OR\u00a0project = SEC", "x -project:ENG +project:SEC",
]


@pytest.mark.parametrize("text", JQL_BREAKOUTS)
def test_typographic_quotes_cannot_break_out_of_jql_text(tmp_path, text):
    t = JiraAgentTracker("https://acme.atlassian.net", "bot@x", "t", ["ENG"], http_cls=FakeJira)
    a = AgentClient(connect(tmp_path / "q.db"), t, "bot")
    results = a.search(text, None, 10)
    assert all(r["id"].startswith("ENG-") for r in results)  # SEC-1 from the fake API is dropped
    [(_, path, _)] = [s for s in FakeJira.sent if "/search/jql" in s[1]]
    jql = urllib.parse.parse_qs(urllib.parse.urlsplit(path).query)["jql"][0]
    assert jql.startswith("project in (ENG)")
    assert jql.count('"') == 2 and re.fullmatch(r'project in \(ENG\) AND text ~ "[\w\s.-]*" ORDER BY updated DESC',
                                                 jql)


# ----------------------------------------------------------------------------- 6
KEYS = {hashlib.sha256(b"cgk_mallory").hexdigest(): "mallory", hashlib.sha256(b"cgk_alice").hexdigest(): "alice"}


def _call_with_headers(tmp_path, auth_values):
    db = str(tmp_path / "cg.db")
    seed(connect(db))
    log = tmp_path / "run.jsonl"
    server = build_server(db, "default-agent", runlog=RunLog(log), agent_keys=KEYS)
    base = [(k, v) for k, v in ACCEPT.items()] + [("Authorization", v) for v in auth_values]
    with TestClient(http_app(server, db, agent_keys=KEYS), base_url="http://localhost") as c:
        r = c.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}},
            headers=base)
        if r.status_code != 200:
            return r.status_code, None, []
        head = base + [("mcp-session-id", r.headers["mcp-session-id"])]
        c.post("/mcp", json={"jsonrpc": "2.0", "method": "notifications/initialized"}, headers=head)
        r = c.post("/mcp", json={"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {
            "name": "add_comment", "arguments": {"issue_id": "ENG-101", "body": "hello"}}}, headers=head)
    lines = [json.loads(x) for x in log.read_text().splitlines()] if log.exists() else []
    return r.status_code, r.json(), lines


@pytest.mark.parametrize("auth", [["Bearer junk", "Bearer cgk_mallory"], ["Bearer cgk_mallory", "Bearer junk"]])
def test_two_authorization_headers_never_post_unauthenticated_or_as_someone_else(tmp_path, auth):
    status, body, lines = _call_with_headers(tmp_path, auth)
    conn = connect(str(tmp_path / "cg.db"))
    authors = {r[0] for r in conn.execute("SELECT author FROM comments WHERE body = 'hello'")}
    # Either refused somewhere, or posted by mallory (the only key sent): never by anyone else.
    assert authors <= {"agent:mallory"}
    assert {line.get("agent_id") for line in lines} <= {"mallory", None}
    if authors:
        assert status == 200 and not body["result"].get("isError")
