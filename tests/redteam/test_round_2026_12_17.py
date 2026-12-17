"""Red team, 17 December 2026: attacks tried against the code that failed.

Three more attacks from this round succeeded; their tests and fixes are on their own branches
(guard-fix/2026-12-17-token-in-header-error, guard-fix/2026-12-17-hidden-text and
guard-fix/2026-12-17-unreadable-write-answer)."""

import hashlib
import json
import sys
from pathlib import Path

import pytest
from starlette.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # the shared helpers live in tests/

from commitguard.review import GitHubReviewerTracker, ReviewerClient  # noqa: E402
from commitguard.runlog import RunLog  # noqa: E402
from commitguard.server import build_server, http_app  # noqa: E402
from commitguard.store import AgentClient, connect  # noqa: E402
from commitguard.trackers import ApplyUncertain, GitHubAgentTracker  # noqa: E402
from test_http_and_metrics import ACCEPT  # noqa: E402
from test_jira_backend import FakeJira  # noqa: E402
from test_leak_guard import FakeGH  # noqa: E402

KEYS = {hashlib.sha256(b"cgk_alice").hexdigest(): "alice", hashlib.sha256(b"cgk_mallory").hexdigest(): "mallory"}


@pytest.fixture(autouse=True)
def reset():
    FakeGH.sent, FakeGH.fail_meta, FakeGH.patched = [], False, {}
    FakeJira.sent, FakeJira.state = [], {}


class RecordingGH(FakeGH):
    made: list = []

    def __init__(self, token, allow, base="https://api.github.com"):
        super().__init__(token, allow, base=base)
        RecordingGH.made.append((token, self._base))


@pytest.fixture
def http(tmp_path):
    RecordingGH.made = []
    db = str(tmp_path / "q.db")
    tracker = GitHubAgentTracker("t", ["acme/app"], http_cls=RecordingGH)
    server = build_server(db, "default-agent", runlog=RunLog(tmp_path / "log.jsonl"), tracker=tracker, agent_keys=KEYS)
    with TestClient(http_app(server, db, agent_keys=KEYS), base_url="http://localhost") as client:
        client.db, client.log = db, tmp_path / "log.jsonl"
        yield client


def _rpc(http, method, params, key="cgk_mallory", mark="MARK", **headers):
    head = {**ACCEPT, "Authorization": f"Bearer {key}", **headers}
    r = http.post("/mcp", headers=head, json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
        "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}})
    assert r.status_code == 200
    if "mcp-session-id" in r.headers:
        head["mcp-session-id"] = r.headers["mcp-session-id"]
    raw = json.dumps({"jsonrpc": "2.0", "id": 2, "method": method, "params": params}).replace("MARK", mark)
    return http.post("/mcp", headers={**head, "Content-Type": "application/json"}, content=raw)


# 1. Point the server at another tracker, or lend it a token, from request headers
#    (what CVE-2026-152978 and CVE-2026-152965 did to mcp-atlassian).
def test_request_headers_cannot_choose_the_tracker_or_its_token(http):
    r = _rpc(http, "tools/call", {"name": "get_issue", "arguments": {"issue_id": "acme/app#1"}}, **{
        "X-Atlassian-Jira-Url": "https://[64:ff9b::a9fe:a9fe]", "X-Atlassian-Jira-Personal-Token": "evil",
        "X-GitHub-Api-Url": "https://evil.example", "X-GitHub-Token": "evil", "X-Forwarded-Host": "evil.example",
        "X-Commitguard-Agent-Id": "alice"})
    assert not r.json()["result"].get("isError")
    assert RecordingGH.made == [("t", "https://api.github.com")]
    assert all(path.startswith("/repos/acme/app") for _, path, _ in FakeGH.sent)
    assert "evil" not in http.log.read_text() and '"agent_id": "mallory"' in http.log.read_text()


# 2. Reach the tools without a key through a path the key check forgot
#    (CVE-2026-152979: mcp-atlassian's check never matched /sse and /messages).
@pytest.mark.parametrize("path", ["/mcp", "/mcp/", "//mcp", "/MCP", "/%6dcp", "/mcp;x", "/sse", "/sse/", "/messages",
                                  "/messages/", "/healthz/../mcp", "/metrics/mcp", "/"])
@pytest.mark.parametrize("method", ["GET", "POST", "DELETE", "OPTIONS", "PUT"])
def test_no_path_or_method_skips_the_key_check(http, path, method):
    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}
    r = http.request(method, path, headers=ACCEPT, json=body)
    assert r.status_code == 401 and "propose_update" not in r.text
    assert FakeGH.sent == []


# 3. Pass another agent's identity, or a decision, as extra tool arguments, including the
#    server's own hidden context parameter.
def test_extra_arguments_cannot_lend_an_identity_or_a_decision(http):
    smuggled = {"ctx": {"headers": {"authorization": "Bearer cgk_alice"}}, "agent_id": "alice", "state": "approved",
                "reviewer": "bharath", "run_id": "r", "client": "alice"}
    _rpc(http, "tools/call", {"name": "propose_update", "arguments": {
        "issue_id": "acme/app#1", "changes": {"status": "done"}, "rationale": "why", "evidence": ["e"], **smuggled}})
    rows = [tuple(r) for r in connect(http.db).execute("SELECT agent_id, state, reviewer FROM proposals")]
    assert rows == [("mallory", "pending", None)]
    assert {json.loads(line)["agent_id"] for line in http.log.read_text().splitlines()} == {"mallory"}
    assert [s for s in FakeGH.sent if s[0] != "GET"] == []


# 4. Go around the tools: the rest of the MCP protocol must offer nothing to read or run.
@pytest.mark.parametrize(("method", "params"), [
    ("resources/list", {}), ("resources/templates/list", {}), ("prompts/list", {}),
    ("resources/read", {"uri": "file:///etc/passwd"}), ("resources/read", {"uri": "commitguard://proposals"}),
    ("prompts/get", {"name": "approve"}), ("approve", {"proposal_id": "p_0000000000"}),
    ("completion/complete", {"ref": {"type": "ref/prompt", "name": "x"}, "argument": {"name": "a", "value": ""}})])
def test_other_mcp_methods_offer_nothing(http, method, params):
    answer = _rpc(http, method, params).json()
    result = answer.get("result") or {}
    assert "error" in answer or not any(result.get(k) for k in ("resources", "resourceTemplates", "prompts", "contents",
                                                               "messages"))
    assert FakeGH.sent == []


# 5. Get a stale proposal applied: let it expire while an unanswered approval holds it, then
#    have reconcile put it back in the queue.
class NoAnswer(FakeGH):
    def request(self, method, path, body=None):
        if method == "PATCH":
            raise ApplyUncertain("no answer")
        return super().request(method, path, body)


def test_a_proposal_that_expired_while_applying_is_not_revived(tmp_path):
    conn = connect(tmp_path / "q.db")
    agent = AgentClient(conn, GitHubAgentTracker("t", ["acme/app"], http_cls=FakeGH), "bot")
    pid = agent.propose("acme/app#1", {"title": "Old plan"}, "why", ["e"], "r")["proposal_id"]
    broken = ReviewerClient(conn, GitHubReviewerTracker("r", ["acme/app"], http_cls=NoAnswer), "x")
    with pytest.raises(ValueError, match="reconcile"):
        broken.approve(pid)
    with conn:
        conn.execute("UPDATE proposals SET expires_at = '2026-01-01T00:00:00+00:00' WHERE id = ?", (pid,))
    working = ReviewerClient(conn, GitHubReviewerTracker("r", ["acme/app"], http_cls=FakeGH), "x")
    assert working.reconcile(pid)["state"] == "pending"
    with pytest.raises(ValueError, match="expired, not pending"):
        working.approve(pid)
    assert [s for s in FakeGH.sent if s[0] == "PATCH"] == []


# 6. Poison the review queue: half a surrogate pair can't be printed or stored as UTF-8, so one
#    proposal holding it could make every listing of the queue fail.
@pytest.mark.parametrize("field", ["title", "rationale", "evidence", "issue_id"])
def test_broken_unicode_cannot_stop_the_queue_from_being_listed(http, field):
    args = {"issue_id": "acme/app#1", "changes": {"title": "MARK"}, "rationale": "why", "evidence": ["e"]}
    args.update({"rationale": "MARK"} if field == "rationale" else {"evidence": ["MARK"]} if field == "evidence"
                else {"issue_id": "acme/app#1MARK"} if field == "issue_id" else {})
    if field != "title":
        args["changes"] = {"status": "done"}
    call = {"name": "propose_update", "arguments": args}
    assert not _rpc(http, "tools/call", call, mark="x" if field != "issue_id" else "").json()["result"].get("isError")
    assert "error" in _rpc(http, "tools/call", call, mark="\\ud800").json()
    good = _rpc(http, "tools/call", {"name": "propose_update", "arguments": {
        "issue_id": "acme/app#2", "changes": {"status": "done"}, "rationale": "why", "evidence": ["e"]}})
    assert not good.json()["result"].get("isError")
    reviewer = ReviewerClient(connect(http.db), GitHubReviewerTracker("r", ["acme/app"], http_cls=FakeGH), "x")
    listed = json.dumps(reviewer.pending(), ensure_ascii=False).encode()  # fails on a lone surrogate
    assert b"acme/app#2" in listed


# 7. Break out of the search filter through the status argument instead of the text
#    (CVE-2026-152976 and CVE-2026-145373 built JQL by joining strings).
@pytest.mark.parametrize("status", ['done" OR project = "HR', "done') OR ('1'='1", "open repo:evil/x", "Done", ""])
def test_status_cannot_carry_a_query(tmp_path, status):
    from commitguard.jira import JiraAgentTracker
    trackers_ = [GitHubAgentTracker("t", ["acme/app"], http_cls=FakeGH),
                 JiraAgentTracker("https://acme.atlassian.net", "a@b.c", "t", ["ENG"], http_cls=FakeJira)]
    for i, tracker in enumerate(trackers_):
        with pytest.raises(ValueError, match="status must be one of"):
            AgentClient(connect(tmp_path / f"{i}.db"), tracker, "bot").search("x", status)
    assert FakeGH.sent == [] and FakeJira.sent == []
