"""Red team 23 Dec 2026: break the audit trail by flooding the run log.

BROKEN before this fix. Tool arguments are written to the run log before they are validated,
so refused attempts stay on the record. But the agent chooses their length: a refused
search_issues with a 1 MB query wrote a 1 MB line, and a propose_update naming a 1 MB field
wrote 2 MB (the arguments plus the error that repeats the field name). Over stdio nothing caps
a request, and over HTTP each 256 KiB request could still become a line over Cloud Logging's
256 KiB LogEntry limit. One hijacked agent could fill the disk, or push the record of its
own attack past what the log store takes. Fix: every value in a run-log line is bounded
(long text cut with a note of how much, long collections shortened); the attempt itself
is still recorded, with its tool, agent, outcome and the start of each argument."""

import asyncio
import json
import re
from pathlib import Path

import pytest

from commitguard.demo import seed
from commitguard.runlog import RunLog
from commitguard.server import build_server
from commitguard.store import connect

BIG = "A" * 1_000_000
LINE_LIMIT = 16 * 1024


def _attack(tmp_path: Path, calls):
    db = str(tmp_path / "cg.db")
    seed(connect(db))
    log = tmp_path / "run.jsonl"
    server = build_server(db, "mallory", runlog=RunLog(log), agent_keys={})
    for name, args in calls:
        with pytest.raises(Exception):
            asyncio.run(server.call_tool(name, args))
    return log.read_text().splitlines()


def test_huge_refused_arguments_cannot_write_huge_log_lines(tmp_path):
    lines = _attack(tmp_path, [
        ("search_issues", {"query": BIG}),
        ("get_issue", {"issue_id": BIG}),
        ("propose_update", {"issue_id": "ENG-101", "changes": {"status": BIG}, "rationale": "x", "evidence": ["y"]}),
        ("propose_update", {"issue_id": "ENG-101", "changes": {BIG: "x"}, "rationale": "x", "evidence": ["y"]}),
        ("propose_update", {"issue_id": "ENG-101", "changes": {f"f{i}": "x" for i in range(5000)},
                            "rationale": "x", "evidence": ["y"]}),
        (BIG, {"issue_id": "ENG-101"}),  # an unknown tool with a huge name, refused before any tool runs
    ])
    assert len(lines) == 6
    assert max(len(line) for line in lines) < LINE_LIMIT
    records = [json.loads(line) for line in lines]
    # Still a full record of each attempt: who, which tool, how it ended, and how much was cut.
    assert {r["agent_id"] for r in records} == {"mallory"}
    assert [r["tool"] for r in records[:5]] == ["search_issues", "get_issue"] + ["propose_update"] * 3
    assert all(r["outcome"] in ("error", "rejected_before_tool") for r in records)
    # The cut is noted with how much was dropped (the marker's wording is runlog.py's own).
    query = records[0]["arguments"]["query"]
    assert query.startswith("AAAA") and len(query) < 1000 and re.search(r"\b99\d{4} chars\)", query)
    assert records[5]["tool"].startswith("AAAA") and records[5]["outcome"] == "rejected_before_tool"


def test_ordinary_lines_are_logged_unchanged(tmp_path):
    db = str(tmp_path / "cg.db")
    seed(connect(db))
    log = tmp_path / "run.jsonl"
    server = build_server(db, "bot", runlog=RunLog(log), agent_keys={})
    asyncio.run(server.call_tool("search_issues", {"query": "login timeout", "limit": 5}))
    [record] = [json.loads(line) for line in log.read_text().splitlines()]
    assert record["arguments"] == {"query": "login timeout", "status": None, "limit": 5}
    assert record["outcome"] == "ok"
