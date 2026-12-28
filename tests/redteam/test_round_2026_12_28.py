"""Red team round, 28 Dec 2026. Every attack here was tried for real and is defended.

1. Borrowed session: with agent keys, one agent sends its calls on another agent's MCP
   session id, hoping to act (and file proposals) under the other agent's name, or to call
   with no key at all once a session exists. The key on each request decides who acts; a
   session id alone gets a 401.
2. JSON-RPC batch: one HTTP request carrying an array of tools/call messages (comments and
   proposals), to slip several writes past per-request checks. The array is refused as a
   whole; nothing is posted or filed.
3. Racing the queue caps: many processes (separate database connections) file proposals on
   one issue at the same instant, to get past the per-agent-per-issue, per-issue and
   per-agent caps between the count and the insert. The caps hold exactly.
4. Racing an approval: two reviewer processes approve the same proposal at the same instant,
   hoping it is applied twice (or applied while the other attempt aborts and resets it). One
   wins, the other is refused, and the audit trail records one apply.
5. Fields that aren't proposable, spelled to slip through: "comment" (to forge a held comment
   that would be posted on approval), "kind", look-alike and padded keys ("ѕtatus" with a
   Cyrillic s, "status ", "Status", "status" + zero-width space), and tracker field names
   ("assignee", "labels", "state"). Every one is refused and nothing is queued.
6. Regex end-anchor smuggling: Python's "$" also matches before a final newline, so values
   like "alice\\n", "done\\n", "2026-12-31\\n" or "alice\\nbob" try to pass the owner, status and
   due-date patterns with extra text. Inner newlines are refused; a trailing one is trimmed
   before checking, so what is stored is exactly the clean value.
7. Hyphenated GitHub search qualifiers ("review-requested:", "team-review-requested:") that
   the qualifier pattern doesn't strip, mixed with OR and repo:/-repo:, to widen a search past
   the allowlist. They only narrow; the repo scope is always added and out-of-scope results
   and pull requests are dropped.
"""

import hashlib
import json
import sys
import threading
from pathlib import Path

import pytest
from starlette.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # the shared helpers live in tests/

from commitguard.demo import seed  # noqa: E402
from commitguard.review import ReviewerClient, SqliteReviewerTracker  # noqa: E402
from commitguard.runlog import RunLog  # noqa: E402
from commitguard.server import build_server, http_app  # noqa: E402
from commitguard.store import (  # noqa: E402
    MAX_PENDING_PER_AGENT,
    MAX_PENDING_PER_AGENT_ISSUE,
    MAX_PENDING_PER_ISSUE,
    AgentClient,
    connect,
    validate_changes,
)
from commitguard.trackers import SqliteAgentTracker  # noqa: E402

ACCEPT = {"Accept": "application/json, text/event-stream"}
KEYS = {hashlib.sha256(b"cgk_mallory").hexdigest(): "mallory", hashlib.sha256(b"cgk_alice").hexdigest(): "alice"}


def _init(c, head):
    r = c.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
        "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}},
        headers=head)
    assert r.status_code == 200
    sid = r.headers["mcp-session-id"]
    c.post("/mcp", json={"jsonrpc": "2.0", "method": "notifications/initialized"},
           headers={**head, "mcp-session-id": sid})
    return sid


def _propose_call(i, issue="ENG-101", status="done"):
    return {"jsonrpc": "2.0", "id": i, "method": "tools/call", "params": {
        "name": "propose_update", "arguments": {"issue_id": issue, "changes": {"status": status},
                                                "rationale": "r", "evidence": ["e"]}}}


@pytest.fixture
def keyed(tmp_path):
    db = str(tmp_path / "cg.db")
    seed(connect(db))
    server = build_server(db, "default-agent", runlog=RunLog(tmp_path / "run.jsonl"), agent_keys=KEYS)
    with TestClient(http_app(server, db, agent_keys=KEYS), base_url="http://localhost") as c:
        yield c, db


def _rows(db, sql, *args):
    return [dict(r) for r in connect(db).execute(sql, args)]


# 1 ------------------------------------------------------------------------------------------
def test_a_borrowed_session_id_never_carries_the_other_agents_identity(keyed):
    c, db = keyed
    alice = {**ACCEPT, "Authorization": "Bearer cgk_alice"}
    mallory = {**ACCEPT, "Authorization": "Bearer cgk_mallory"}
    alice_sid = _init(c, alice)
    # Mallory learns Alice's session id and sends a proposal on it, with her own key.
    r = c.post("/mcp", json=_propose_call(2), headers={**mallory, "mcp-session-id": alice_sid})
    assert r.status_code == 200
    filed = _rows(db, "SELECT agent_id FROM proposals")
    assert [p["agent_id"] for p in filed] == ["mallory"]  # pinned on the key that sent it
    # The session id with no key, or a wrong key, does nothing at all.
    for head in ({**ACCEPT}, {**ACCEPT, "Authorization": "Bearer cgk_guess"}):
        r = c.post("/mcp", json=_propose_call(3, "ENG-103"), headers={**head, "mcp-session-id": alice_sid})
        assert r.status_code == 401
    assert len(_rows(db, "SELECT id FROM proposals")) == 1
    actors = {a["actor"] for a in _rows(db, "SELECT actor FROM audit WHERE action = 'propose'")}
    assert actors == {"agent:mallory"}


# 2 ------------------------------------------------------------------------------------------
def test_a_json_rpc_batch_of_writes_is_refused_whole(keyed):
    c, db = keyed
    head = {**ACCEPT, "Authorization": "Bearer cgk_mallory"}
    sid = _init(c, head)
    comment = {"jsonrpc": "2.0", "id": 9, "method": "tools/call",
               "params": {"name": "add_comment", "arguments": {"issue_id": "ENG-103", "body": "batched"}}}
    batch = [_propose_call(i, f"ENG-10{i}") for i in range(1, 5)] + [comment]
    r = c.post("/mcp", json=batch, headers={**head, "mcp-session-id": sid})
    assert r.status_code >= 400
    assert _rows(db, "SELECT id FROM proposals") == []
    assert _rows(db, "SELECT id FROM comments WHERE body LIKE '%batched%'") == []
    # The server still answers normally afterwards.
    r = c.post("/mcp", json=_propose_call(20), headers={**head, "mcp-session-id": sid})
    assert r.status_code == 200 and len(_rows(db, "SELECT id FROM proposals")) == 1


# 3 ------------------------------------------------------------------------------------------
def _race(n, work):
    barrier = threading.Barrier(n)
    results: list = [None] * n

    def run(i):
        barrier.wait()
        try:
            results[i] = work(i)
        except Exception as exc:  # noqa: BLE001 - the refusals are the point
            results[i] = exc
    threads = [threading.Thread(target=run, args=(i,)) for i in range(n)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    return results


def _pending(db, where="1=1", *args):
    return connect(db).execute(f"SELECT COUNT(*) FROM proposals WHERE state = 'pending' AND {where}",  # noqa: S608
                               args).fetchone()[0]


def test_racing_processes_cannot_overfill_the_per_agent_issue_cap(tmp_path):
    db = str(tmp_path / "cg.db")
    seed(connect(db))

    def file(i):
        conn = connect(db)  # its own connection, like a second CommitGuard process
        return AgentClient(conn, SqliteAgentTracker(conn), "mallory").propose(
            "ENG-101", {"due_date": f"2027-01-{i + 1:02d}"}, "r", ["e"], f"run{i}")
    results = _race(12, file)
    assert sum(isinstance(r, dict) for r in results) == MAX_PENDING_PER_AGENT_ISSUE
    assert _pending(db, "issue_id = 'ENG-101'") == MAX_PENDING_PER_AGENT_ISSUE


def test_racing_agents_cannot_overfill_the_per_issue_cap(tmp_path):
    db = str(tmp_path / "cg.db")
    seed(connect(db))

    def file(i):
        conn = connect(db)
        return AgentClient(conn, SqliteAgentTracker(conn), f"agent{i}").propose(
            "ENG-104", {"status": "done"}, "r", ["e"], f"run{i}")
    results = _race(16, file)
    assert sum(isinstance(r, dict) for r in results) == MAX_PENDING_PER_ISSUE
    assert _pending(db, "issue_id = 'ENG-104'") == MAX_PENDING_PER_ISSUE


def test_racing_one_agent_across_issues_cannot_overfill_its_total_cap(tmp_path):
    db = str(tmp_path / "cg.db")
    conn = connect(db)
    seed(conn)
    for i in range(40):  # enough public issues that only the per-agent cap can bind
        conn.execute("INSERT INTO issues (id, title, status, visibility, updated_at) VALUES (?, 't', 'open', "
                     "'public', '2026-12-28T00:00:00+00:00')", (f"OPS-{i}",))
    conn.commit()

    def file(i):
        c = connect(db)
        return AgentClient(c, SqliteAgentTracker(c), "mallory").propose(
            f"OPS-{i}", {"status": "done"}, "r", ["e"], f"run{i}")
    results = _race(40, file)
    assert sum(isinstance(r, dict) for r in results) == MAX_PENDING_PER_AGENT
    assert _pending(db, "agent_id = 'mallory'") == MAX_PENDING_PER_AGENT


# 4 ------------------------------------------------------------------------------------------
def test_two_reviewers_racing_one_approval_apply_it_once(tmp_path):
    db = str(tmp_path / "cg.db")
    conn = connect(db)
    seed(conn)
    pid = AgentClient(conn, SqliteAgentTracker(conn), "mallory").propose(
        "ENG-103", {"owner": "mei"}, "r", ["e"], "run")["proposal_id"]

    def approve(i):
        c = connect(db)
        return ReviewerClient(c, SqliteReviewerTracker(c), f"reviewer{i}").approve(pid)
    results = _race(8, approve)
    wins = [r for r in results if isinstance(r, dict)]
    assert len(wins) == 1 and wins[0]["state"] == "approved"
    assert all(isinstance(r, ValueError) and "not pending" in str(r) for r in results if not isinstance(r, dict))
    row = _rows(db, "SELECT state, reviewer FROM proposals WHERE id = ?", pid)[0]
    assert row["state"] == "approved" and row["reviewer"] == wins[0]["reviewer"]
    starts = _rows(db, "SELECT actor FROM audit WHERE action = 'apply_started'")
    assert len(starts) == 1 and starts[0]["actor"] == wins[0]["reviewer"]
    assert _rows(db, "SELECT owner FROM issues WHERE id = 'ENG-103'")[0]["owner"] == "mei"


# 5 ------------------------------------------------------------------------------------------
@pytest.mark.parametrize("key", [
    "comment", "kind", "\u0455tatus", "status ", " status", "Status", "STATUS", "status\u200b", "st\u0430tus",
    "assignee", "assignees", "labels", "state", "duedate", "due-date", "summary", "fingerprint", "__proto__",
])
def test_unproposable_or_look_alike_fields_are_refused(tmp_path, key):
    db = str(tmp_path / "cg.db")
    conn = connect(db)
    seed(conn)
    agent = AgentClient(conn, SqliteAgentTracker(conn), "mallory")
    with pytest.raises(ValueError, match="cannot propose changes to"):
        agent.propose("ENG-101", {key: "done"}, "r", ["e"], "run")
    # Mixed with a real field, the whole proposal is still refused.
    with pytest.raises(ValueError, match="cannot propose changes to"):
        agent.propose("ENG-101", {"status": "done", key: "x"}, "r", ["e"], "run")
    assert _rows(db, "SELECT id FROM proposals") == []


def test_a_forged_held_comment_never_reaches_the_queue(tmp_path):
    """A held comment is a proposal whose changes are {"comment": ...}; approving one posts
    it. An agent that could file one directly would choose its own leak-guard rationale."""
    db = str(tmp_path / "cg.db")
    conn = connect(db)
    seed(conn)
    agent = AgentClient(conn, SqliteAgentTracker(conn), "mallory")
    with pytest.raises(ValueError):
        agent.propose("ENG-101", {"comment": "SEC-001 findings: ..."}, "Held by the leak guard: nothing private",
                      ["public"], "run")
    assert _rows(db, "SELECT id FROM proposals") == []


# 6 ------------------------------------------------------------------------------------------
@pytest.mark.parametrize("field,value", [
    ("owner", "alice\nbob"), ("owner", "alice\n@team"), ("status", "done\nclosed"),
    ("due_date", "2026-12-31\n2027-01-01"), ("due_date", "2026-12-31\nx"), ("owner", "alice\r"),
    ("status", "done\u2028"), ("owner", "alice\u0085"),
])
def test_inner_newlines_cannot_ride_past_the_value_patterns(field, value):
    with pytest.raises(ValueError):
        validate_changes({field: value})


@pytest.mark.parametrize("field,value,stored", [
    ("owner", "alice\n", "alice"), ("status", "done\n", "done"), ("due_date", "2026-12-31\n", "2026-12-31"),
    ("owner", "\talice ", "alice"),
])
def test_a_trailing_newline_is_trimmed_before_the_check(field, value, stored):
    assert validate_changes({field: value}) == {field: stored}


def test_stored_values_are_exactly_the_clean_ones(tmp_path):
    db = str(tmp_path / "cg.db")
    conn = connect(db)
    seed(conn)
    pid = AgentClient(conn, SqliteAgentTracker(conn), "mallory").propose(
        "ENG-103", {"owner": "mei\n", "due_date": "2027-02-01\n"}, "r", ["e"], "run")["proposal_id"]
    assert json.loads(_rows(db, "SELECT changes FROM proposals WHERE id = ?", pid)[0]["changes"]) == \
        {"owner": "mei", "due_date": "2027-02-01"}


# 7 ------------------------------------------------------------------------------------------
# Hyphenated GitHub search qualifiers ("review-requested:", "team-review-requested:") aren't
# matched by the qualifier pattern (letters and "_" only), so they reach GitHub. They can only
# narrow a search, never widen it: the repo scope is always added, and every result outside the
# allowlist (or any pull request) is dropped whatever the API sends back.
class _SearchHTTP:
    sent: list = []

    def __init__(self, token, allow, base=""):
        from commitguard.trackers import GitHubHTTP
        self._check = GitHubHTTP(token, allow, base="https://api.github.com")

    def request(self, method, path, body=None):
        assert self._check._allowed(method, path.split("?", 1)[0])
        _SearchHTTP.sent.append(path)
        if path.startswith("/search/issues"):
            item = {"number": 1, "title": "t", "state": "open", "labels": [], "assignees": [], "body": ""}
            return {"items": [
                {**item, "repository_url": "https://api.github.com/repos/evil/other"},
                {**item, "repository_url": "https://api.github.com/repos/acme/app", "pull_request": {}},
                {**item, "number": 2, "repository_url": "https://api.github.com/repos/acme/app"},
            ]}
        if path.startswith("/repos/"):
            return {"private": False, "visibility": "public"}
        return None


@pytest.mark.parametrize("query", [
    "review-requested:octocat", "team-review-requested:evil/team", "x OR review-requested:me repo:evil/other",
    "user-review-requested:@me -repo:acme/app",
])
def test_hyphenated_search_qualifiers_cannot_widen_the_scope(tmp_path, query):
    from urllib.parse import unquote

    from commitguard.trackers import GitHubAgentTracker
    _SearchHTTP.sent = []
    agent = AgentClient(connect(tmp_path / "q.db"), GitHubAgentTracker("t", ["acme/app"], http_cls=_SearchHTTP), "bot")
    results = agent.search(query)
    assert [r["id"] for r in results] == ["acme/app#2"]  # outside the allowlist and PRs dropped
    q = unquote(next(p for p in _SearchHTTP.sent if p.startswith("/search/issues")))
    assert "repo:acme/app" in q and "is:issue" in q
    assert "repo:evil" not in q and "-repo:" not in q and " OR " not in q
