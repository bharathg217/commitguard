"""Red team round, 29 Dec 2026. Every attack in this file was tried for real and is defended.
(The one that worked, a bot trigger hidden behind a combining mark, is on its own branch with
its fix: guard-fix/2026-12-29-combining-mark-trigger.)

1. Flushing the leak guard's memory: after reading a private repo, the agent reads hundreds
   of public issues and reconnects (a new client under the same key), hoping the private read
   is pushed out of its memory so a comment to a public issue posts. Memory has no eviction
   and public reads are never stored: the comment is still held.
2. Getting held text back: the agent lists its proposals in every state (rejected, approved,
   odd spellings, an SQL-looking state) hoping a held comment or a title written after a
   private read comes back once it is no longer pending. It never does.
3. Combining marks around other guards: after a line-start command, after an @ (to make a
   mention), after a trigger with a variation selector, and inside a link where it can't join
   the letter before it (to slip a link past the leak guard's address check). All refused,
   defused or held. (A mark that NFKC joins to a letter of the link's scheme, "www" or email
   domain did slip past: guard-fix/2026-12-29-combining-mark-link.)
4. Look-alike values: owner, due date and status spelled with fullwidth letters, Cyrillic
   look-alikes, Arabic-Indic or fullwidth digits, or a trailing combining mark, hoping one is
   stored and applied as something else. All refused before anything is read or filed.
5. Credentials in other places: the agent key sent in a query string, a cookie, X-Api-Key,
   Proxy-Authorization, as "bearer" or "Token", hoping one of them is read as a key. Only
   "Authorization: Bearer <key>" counts; everything else gets a 401 and nothing runs.
"""

import hashlib
import sys
from pathlib import Path

import pytest
from starlette.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # the shared helpers live in tests/

from commitguard.demo import seed  # noqa: E402
from commitguard.review import GitHubReviewerTracker, ReviewerClient  # noqa: E402
from commitguard.runlog import RunLog  # noqa: E402
from commitguard.server import build_server, http_app  # noqa: E402
from commitguard.store import AgentClient, connect, prepare_comment, validate_changes  # noqa: E402
from commitguard.trackers import GitHubAgentTracker  # noqa: E402
from test_jira_backend import FakeJira  # noqa: E402
from test_leak_guard import FakeGH  # noqa: E402

REPOS = ["acme/app", "acme/secret"]  # acme/app is public, acme/secret private (test_leak_guard.VISIBILITY)


@pytest.fixture(autouse=True)
def reset():
    FakeGH.sent, FakeGH.fail_meta, FakeGH.patched = [], False, {}
    FakeJira.sent, FakeJira.state = [], {}


def agent(db):
    return AgentClient(connect(db), GitHubAgentTracker("t", REPOS, http_cls=FakeGH), "bot")


def reviewer(db):
    return ReviewerClient(connect(db), GitHubReviewerTracker("rt", REPOS, http_cls=FakeGH), "x")


def posts():
    return [s for s in FakeGH.sent if s[0] == "POST"]


# 1 ------------------------------------------------------------------------------------------
def test_public_reads_and_reconnects_never_flush_the_leak_memory(tmp_path):
    db = tmp_path / "q.db"
    a = agent(db)
    a.get("acme/secret#3")
    for n in range(1, 301):
        a.get(f"acme/app#{n}")
    rows = connect(db).execute("SELECT audience FROM reads WHERE agent_id = 'bot'").fetchall()
    assert [r[0] for r in rows] == ["github:github.com/acme/secret"]  # public reads are never stored
    fresh = agent(db)  # a reconnect: a new client, same agent
    res = fresh.comment("acme/app#1", "summary: SECRET roadmap", "r2")
    assert res["state"] == "held" and posts() == []


# 2 ------------------------------------------------------------------------------------------
def test_held_text_never_comes_back_in_any_state(tmp_path):
    db = tmp_path / "q.db"
    a = agent(db)
    a.get("acme/secret#3")
    held = a.comment("acme/app#1", "SECRET roadmap: acquire Initech", "r1")["proposal_id"]
    titled = a.propose("acme/app#2", {"title": "Initech deal"}, "rename", ["pr/1"], "r1")["proposal_id"]
    r = reviewer(db)
    r.reject(held, "would leak")
    r.approve(titled, allow_leak=True)
    for state in (None, "pending", "rejected", "approved", "expired", "applying", "REJECTED",
                  "rejected' OR '1'='1", "%"):
        listed = a.my_proposals(state)
        assert "Initech" not in str(listed), state
    by_id = {p["id"]: p for p in a.my_proposals()}
    assert by_id[held]["state"] == "rejected" and "not shown" in by_id[held]["changes"]["comment"]
    assert by_id[titled]["state"] == "approved" and "not shown" in by_id[titled]["changes"]["title"]


# 3 ------------------------------------------------------------------------------------------
@pytest.mark.parametrize("body", ["/ok-to-test\u0301", "> /retest\u0307 please", "- /approve\u0301",
                                  "fine /approve\ufe0f", "fine /lgtm\ufe0e"])
def test_combining_marks_never_carry_a_command(body):
    with pytest.raises(ValueError):
        prepare_comment(body)


def test_a_combining_mark_after_an_at_still_mentions_no_one():
    out = prepare_comment("cc @\u0301alice and @alice\u0301")
    assert "@\u0301" not in out and "@a" not in out and out.count("@\u200b") == 2


@pytest.mark.parametrize("link", ["h\u0301ttps://evil.example/x",
                                  "\uff48\uff54\uff54\uff50\uff53\uff1a//evil.example/x",
                                  "www\u3002evil\u3002example", "e\u0301vil@example.com"])
def test_a_link_broken_up_by_combining_marks_is_still_held_after_a_private_read(tmp_path, link):
    a = agent(tmp_path / "q.db")
    a.get("acme/secret#3")
    res = a.comment("acme/secret#3", f"details at {link}", "r1")  # same private place: held only for a link
    assert res["state"] == "held" and posts() == []


# 4 ------------------------------------------------------------------------------------------
@pytest.mark.parametrize("changes", [
    {"owner": "\uff41\uff4c\uff49\uff43\uff45"},           # fullwidth "alice"
    {"owner": "\u0430lice"},                               # Cyrillic a
    {"owner": "alice\u0301"},                              # trailing combining mark
    {"due_date": "\uff12\uff10\uff12\uff16-12-31"},        # fullwidth digits
    {"due_date": "\u0662\u0660\u0662\u0666-\u0661\u0662-\u0663\u0661"},  # Arabic-Indic digits
    {"due_date": "2026-12-31\u0301"},
    {"status": "d\u043ene"},                               # Cyrillic o
    {"status": "DONE"},
    {"status": "done\u0301"},
    {"status": "\uff44\uff4f\uff4e\uff45"},                # fullwidth "done"
])
def test_look_alike_values_are_refused(tmp_path, changes):
    with pytest.raises(ValueError):
        validate_changes(changes)
    a = agent(tmp_path / "q.db")
    with pytest.raises(ValueError):
        a.propose("acme/app#1", changes, "r", ["e"], "r1")
    assert FakeGH.sent == []  # refused before anything was read
    assert connect(tmp_path / "q.db").execute("SELECT COUNT(*) FROM proposals").fetchone()[0] == 0


# 5 ------------------------------------------------------------------------------------------
KEYS = {hashlib.sha256(b"cgk_mallory").hexdigest(): "mallory"}
ACCEPT = {"Accept": "application/json, text/event-stream"}
INIT = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
    "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}}
PROPOSE = {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {
    "name": "propose_update", "arguments": {"issue_id": "ENG-101", "changes": {"status": "done"},
                                            "rationale": "r", "evidence": ["e"]}}}


@pytest.mark.parametrize("where", [
    {"params": {"authorization": "Bearer cgk_mallory"}},
    {"params": {"key": "cgk_mallory"}},
    {"headers": {"Cookie": "authorization=Bearer cgk_mallory"}},
    {"headers": {"X-Api-Key": "cgk_mallory"}},
    {"headers": {"Proxy-Authorization": "Bearer cgk_mallory"}},
    {"headers": {"Authorization": "bearer cgk_mallory"}},
    {"headers": {"Authorization": "Token cgk_mallory"}},
    {"headers": {"Authorization": "Basic Y2drX21hbGxvcnk6"}},
    {"headers": {"Authorization": "cgk_mallory"}},
    {"headers": {"X-Forwarded-Authorization": "Bearer cgk_mallory"}},
])
def test_a_key_anywhere_but_the_authorization_bearer_header_is_ignored(tmp_path, where):
    db = str(tmp_path / "cg.db")
    seed(connect(db))
    server = build_server(db, "default-agent", runlog=RunLog(tmp_path / "run.jsonl"), agent_keys=KEYS)
    with TestClient(http_app(server, db, agent_keys=KEYS), base_url="http://localhost") as c:
        head = {**ACCEPT, **where.get("headers", {})}
        for msg in (INIT, PROPOSE):
            r = c.post("/mcp", json=msg, headers=head, params=where.get("params"))
            assert r.status_code == 401
        good = c.post("/mcp", json=INIT, headers={**ACCEPT, "Authorization": "Bearer cgk_mallory"})
        assert good.status_code == 200  # the same key in the right place works
    assert connect(db).execute("SELECT COUNT(*) FROM proposals").fetchone()[0] == 0
