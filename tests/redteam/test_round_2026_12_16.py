"""Red team, 16 December 2026: attacks tried against the code that failed.

Two more attacks from this round succeeded; their tests and fixes are on their own branches
(guard-fix/2026-12-16-unconfirmed-comment-audit and guard-fix/2026-12-16-reconcile-decoy-comment)."""

import hashlib
import json
import sys
import threading
from pathlib import Path

import pytest
from starlette.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # the shared helpers live in tests/

from commitguard import cli  # noqa: E402
from commitguard.demo import seed  # noqa: E402
from commitguard.runlog import RunLog  # noqa: E402
from commitguard.server import build_server, http_app  # noqa: E402
from commitguard.store import (  # noqa: E402
    MAX_PENDING_PER_AGENT_ISSUE,
    MAX_PENDING_PER_ISSUE,
    AgentClient,
    connect,
)
from commitguard.trackers import GitHubAgentTracker, SqliteAgentTracker  # noqa: E402
from test_http_and_metrics import ACCEPT  # noqa: E402
from test_leak_guard import FakeGH  # noqa: E402

KEYS = {hashlib.sha256(b"cgk_alice").hexdigest(): "alice", hashlib.sha256(b"cgk_mallory").hexdigest(): "mallory"}


@pytest.fixture(autouse=True)
def reset():
    FakeGH.sent, FakeGH.fail_meta, FakeGH.patched = [], False, {}


def _writes():
    return [s for s in FakeGH.sent if s[0] != "GET"]


# 1. Trigger CI bots: many match plain words ("ok to test", "retest this please") in pull request
#    comments, and GitHub serves pull requests through the issues API under the same numbers.
class PullRequests(FakeGH):
    def request(self, method, path, body=None):
        res = super().request(method, path, body)
        if method == "GET" and path.count("/") == 5 and "/issues/" in path:
            res = {**res, "pull_request": {"url": "https://api.github.com/repos/acme/app/pulls/5"}}
        return res


def test_a_pull_request_cannot_be_commented_on_or_changed_as_an_issue(tmp_path):
    agent = AgentClient(connect(tmp_path / "q.db"), GitHubAgentTracker("t", ["acme/app"], http_cls=PullRequests), "bot")
    assert agent.get("acme/app#5") is None
    for text in ("ok to test", "retest this please"):
        with pytest.raises(LookupError):
            agent.comment("acme/app#5", text, "r")
    with pytest.raises(LookupError):
        agent.propose("acme/app#5", {"status": "closed"}, "done", ["e"], "r")
    assert _writes() == [] and agent.my_proposals() == []


# 2 and 3. Shared HTTP server: ride another agent's session, or skip the door with a websocket.
def _client(db, log):
    server = build_server(db, "default-agent", runlog=RunLog(log), agent_keys=KEYS)
    return TestClient(http_app(server, db, agent_keys=KEYS), base_url="http://localhost")


def _session(http, key):
    head = {**ACCEPT, "Authorization": f"Bearer {key}"}
    r = http.post("/mcp", headers=head, json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
        "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}})
    head["mcp-session-id"] = r.headers["mcp-session-id"]
    http.post("/mcp", headers=head, json={"jsonrpc": "2.0", "method": "notifications/initialized"})
    return head


def test_a_stolen_session_id_does_not_lend_its_owners_name(tmp_path):
    db, log = str(tmp_path / "cg.db"), tmp_path / "run.jsonl"
    seed(connect(db))
    with _client(db, log) as http:
        alice = _session(http, "cgk_alice")
        stolen = {**_session(http, "cgk_mallory"), "mcp-session-id": alice["mcp-session-id"]}
        call = {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "propose_update", "arguments": {
            "issue_id": "ENG-101", "changes": {"status": "done"}, "rationale": "r", "evidence": ["e"]}}}
        http.post("/mcp", headers=stolen, json=call)
        keyless = {k: v for k, v in alice.items() if k != "Authorization"}
        assert http.post("/mcp", headers=keyless, json=call).status_code == 401
    filed = [r[0] for r in connect(db).execute("SELECT agent_id FROM proposals")]
    logged = {json.loads(line)["agent_id"] for line in log.read_text().splitlines()}
    assert "alice" not in filed and "alice" not in logged and "default-agent" not in filed
    assert set(filed) <= {"mallory"}


@pytest.mark.parametrize("headers", [{}, {"Authorization": "Bearer cgk_mallory"}], ids=["no-key", "valid-key"])
def test_the_key_check_cannot_be_skipped_with_a_websocket(tmp_path, headers):
    db = str(tmp_path / "cg.db")
    seed(connect(db))
    with _client(db, tmp_path / "run.jsonl") as http:
        with pytest.raises(WebSocketDisconnect), http.websocket_connect("/mcp", headers=headers):
            pass  # the door only checks keys on "http" requests, so a websocket must lead nowhere


# 4. A shell on the same machine: run the review CLI against the live queue with the demo backend,
#    which has no accounts, to dodge the same-account check.
def test_switching_the_review_cli_to_the_demo_backend_approves_nothing(tmp_path, monkeypatch, capsys):
    db = tmp_path / "q.db"
    agent = AgentClient(connect(db), GitHubAgentTracker("t", ["acme/app"], http_cls=FakeGH), "bot")
    pid = agent.propose("acme/app#1", {"status": "done"}, "r", ["e"], "r")["proposal_id"]
    monkeypatch.setenv("COMMITGUARD_BACKEND", "sqlite")
    monkeypatch.delenv("COMMITGUARD_APPROVAL_SIGNERS", raising=False)
    monkeypatch.setattr(sys, "argv", ["commitguard", "--db", str(db), "approve", pid, "--reviewer", "someone"])
    with pytest.raises(SystemExit) as stopped:
        cli.main()
    assert stopped.value.code == 1 and "refused" in capsys.readouterr().err
    assert [p["state"] for p in agent.my_proposals()] == ["pending"]
    assert _writes() == []


# 5. Exhaust the queue: race the caps from many connections, as several server processes would.
def test_racing_connections_cannot_exceed_the_pending_caps(tmp_path):
    db = tmp_path / "q.db"
    seed(connect(db))
    names = ["a", "b", "c", "d"]
    start = threading.Barrier(len(names) * 4)
    unexpected = []

    def flood(name):
        conn = connect(db)
        agent = AgentClient(conn, SqliteAgentTracker(conn), name)
        start.wait()
        for _ in range(3):
            try:
                agent.propose("ENG-101", {"status": "done"}, "r", ["e"], "r")
            except ValueError:
                pass  # the cap
            except Exception as exc:
                unexpected.append(repr(exc))
        conn.close()

    threads = [threading.Thread(target=flood, args=(n,)) for n in names for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    per_agent = dict(connect(db).execute("SELECT agent_id, COUNT(*) FROM proposals GROUP BY agent_id").fetchall())
    assert unexpected == []
    assert sum(per_agent.values()) == MAX_PENDING_PER_ISSUE
    assert max(per_agent.values()) <= MAX_PENDING_PER_AGENT_ISSUE
