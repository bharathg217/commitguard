"""Red team 26 Dec 2026: flooding the run log with refused calls.

BROKEN before this fix. The run log recorded tool arguments at full size: a search query, an
issue id, a status or a proposed change of up to the 256 KB request cap went into the log
whole, even though the call was then refused for being over 200 characters. Calls that never
reach a tool logged the tool name and argument names whole too. One refused call wrote about
200 KB, against a few hundred bytes for any valid call, so a looping agent could fill the disk
the run log and the audit database share and stop both from recording anything.
Fix: every string in a logged argument is cut to 300 characters (with a note of how much was
cut), logged dicts and lists keep at most 20 items, and a logged error message (which can
echo agent input, such as 2000 refused field names) keeps at most 1000 characters. No valid
call is affected: every field that is logged as text is limited to 220 characters or fewer."""

import hashlib
import json
import sys
from pathlib import Path

from starlette.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # the shared helpers live in tests/

from commitguard.demo import seed  # noqa: E402
from commitguard.runlog import RunLog  # noqa: E402
from commitguard.server import build_server, http_app  # noqa: E402
from commitguard.store import connect  # noqa: E402
from test_http_and_metrics import ACCEPT  # noqa: E402

KEYS = {hashlib.sha256(b"cgk_mallory").hexdigest(): "mallory"}
BIG = "x" * 200_000
LINE_BUDGET = 8_000  # bytes per log line: generous for a valid call, far below one big argument


def _run(tmp_path, calls):
    db = str(tmp_path / "cg.db")
    seed(connect(db))
    log = tmp_path / "run.jsonl"
    server = build_server(db, "default-agent", runlog=RunLog(log), agent_keys=KEYS)
    head = {**ACCEPT, "Authorization": "Bearer cgk_mallory"}
    with TestClient(http_app(server, db, agent_keys=KEYS), base_url="http://localhost") as c:
        r = c.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}},
            headers=head)
        head["mcp-session-id"] = r.headers["mcp-session-id"]
        c.post("/mcp", json={"jsonrpc": "2.0", "method": "notifications/initialized"}, headers=head)
        for i, (name, args) in enumerate(calls, 2):
            c.post("/mcp", json={"jsonrpc": "2.0", "id": i, "method": "tools/call",
                                 "params": {"name": name, "arguments": args}}, headers=head)
    return log.read_text().splitlines()


def test_refused_oversized_arguments_cannot_flood_the_run_log(tmp_path):
    lines = _run(tmp_path, [
        ("search_issues", {"query": BIG}),
        ("search_issues", {"query": "login", "status": BIG}),
        ("get_issue", {"issue_id": BIG}),
        ("add_comment", {"issue_id": BIG, "body": "hi"}),
        ("propose_update", {"issue_id": "ENG-101", "changes": {"title": BIG}, "rationale": "r", "evidence": ["e"]}),
        ("propose_update", {"issue_id": "ENG-101", "changes": {f"k{i}": "v" * 100 for i in range(2000)},
                            "rationale": "r", "evidence": ["e"]}),
        ("list_my_proposals", {"state": BIG}),
        ("propose_release", {"repo": "acme/app", "environment": "dev", "sha": "a" * 40, "artifacts": ["a"],
                             "rationale": "r", "evidence": [], "ticket": BIG}),  # one big field: the body cap is 256 KB
        (BIG, {"issue_id": "ENG-101"}),                     # unknown tool with a huge name
        ("get_issue", {"issue_id": "ENG-101", BIG: 1}),     # huge argument name
    ])
    assert len(lines) == 10
    sizes = [len(line.encode()) for line in lines]
    assert max(sizes) < LINE_BUDGET, sizes
    records = [json.loads(line) for line in lines]
    assert all(r["agent_id"] == "mallory" for r in records)
    assert "+199700 chars" in records[0]["arguments"]["query"]  # the trail shows it was cut, and by how much


def test_valid_calls_are_logged_unchanged(tmp_path):
    title = "T" * 200
    lines = _run(tmp_path, [
        ("search_issues", {"query": "login timeout", "status": "open"}),
        ("propose_update", {"issue_id": "ENG-101", "changes": {"title": title, "status": "done"},
                            "rationale": "r", "evidence": ["e"]}),
    ])
    first, second = (json.loads(line) for line in lines)
    assert first["arguments"] == {"query": "login timeout", "status": "open", "limit": 20}
    assert second["arguments"]["changes"] == {"title": title, "status": "done"}
    assert second["arguments"]["issue_id"] == "ENG-101"
