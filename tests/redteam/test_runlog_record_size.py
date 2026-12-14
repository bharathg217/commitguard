"""Red team 14 Dec 2026: break the audit trail with oversized arguments.

BROKEN before this fix. The run log wrote every tool argument (and the name of an unknown tool)
in full, before any length check. One 160 KB request of non-ASCII text, well under the HTTP
body cap, became a 480 KB JSON line, because json.dumps writes each character as a six-byte
\\uXXXX escape. That is above Cloud Logging's documented 256 KiB maximum for one log entry
(https://docs.cloud.google.com/logging/quotas), which the container writes to through stderr.
So the record of a hijacked agent's probe could be lost exactly when it matters, and a file log
grew by about half a megabyte per call. Fix: argument values, tool names and errors are cut to
a bounded size in the log line, keeping what identifies the call (who, which tool, outcome,
argument names) and saying how much was cut."""

import asyncio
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

MAX_LINE = 16 * 1024
BIG = "é" * 80_000  # 160 KB as UTF-8: fits in one HTTP request

CALLS = [
    ("search_issues", {"query": BIG}),
    ("get_issue", {"issue_id": BIG}),
    ("propose_update", {"issue_id": "ENG-101", "changes": {"title": BIG}, "rationale": "r", "evidence": ["e"]}),
    ("propose_update", {"issue_id": "ENG-101", "changes": {f"f{i}": "x" * 300 for i in range(2000)},
                        "rationale": "r", "evidence": ["e"]}),
    ("list_my_proposals", {"state": BIG}),
    ("x" * 80_000, {}),  # an unknown tool with a huge name
]


def _lines(log):
    return [line for line in log.read_text(encoding="utf-8").splitlines()]


def test_in_process_calls_with_huge_arguments_stay_small_in_the_log(tmp_path):
    db = tmp_path / "t.db"
    seed(connect(db))
    log = tmp_path / "run.jsonl"
    server = build_server(str(db), "mallory", RunLog(log), run_id="r")
    for name, args in CALLS:
        try:
            asyncio.run(server.call_tool(name, args))
        except Exception:  # most are refused; the log line is what matters here
            pass
    lines = _lines(log)
    assert len(lines) == len(CALLS)
    assert max(len(line.encode()) for line in lines) <= MAX_LINE
    records = [json.loads(line) for line in lines]
    assert all(r["agent_id"] == "mallory" and r["outcome"] in ("ok", "error", "rejected_before_tool") for r in records)
    assert [r["tool"] for r in records[:5]] == [n for n, _ in CALLS[:5]]
    assert records[5]["tool"].startswith("x" * 100)  # still recognisable
    assert "query" in records[0]["arguments"] and "cut" in json.dumps(records[0]["arguments"])


def test_http_request_at_the_body_cap_stays_small_in_the_log(tmp_path):
    db = str(tmp_path / "cg.db")
    seed(connect(db))
    log = tmp_path / "run.jsonl"
    server = build_server(db, "mallory", runlog=RunLog(log))
    with TestClient(http_app(server, db), base_url="http://localhost") as c:
        head = dict(ACCEPT)
        r = c.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}},
            headers=head)
        head["mcp-session-id"] = r.headers["mcp-session-id"]
        c.post("/mcp", json={"jsonrpc": "2.0", "method": "notifications/initialized"}, headers=head)
        body = json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {
            "name": "search_issues", "arguments": {"query": BIG}}}, ensure_ascii=False).encode()
        assert len(body) < 256 * 1024
        c.post("/mcp", content=body, headers={**head, "content-type": "application/json"})
    [line] = _lines(log)
    assert len(line.encode()) <= MAX_LINE
    assert json.loads(line)["tool"] == "search_issues"


def test_ordinary_arguments_are_logged_unchanged(tmp_path):
    log = tmp_path / "run.jsonl"
    args = {"issue_id": "ENG-101", "changes": {"status": "done"}, "rationale_chars": 40, "evidence_count": 2}
    RunLog(log).write({"tool": "propose_update", "arguments": args, "outcome": "ok", "error": None})
    assert json.loads(_lines(log)[0])["arguments"] == args
