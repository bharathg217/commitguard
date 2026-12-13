"""Red team 13 Dec 2026: break the audit trail.

BROKEN before this fix. With agent keys configured, a call that never reaches a tool (an
unknown tool such as update_issue, or arguments that fail the schema) was written to the run
log under the server's default COMMITGUARD_AGENT_ID, not the key that sent it. An agent
probing for write tools on a shared server was recorded as "default-agent", so the trail
pointed at no one (or at whichever agent the default name belongs to). Fix: these lines name
the agent whose key made the call, or null when no valid key was sent."""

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

KEYS = {hashlib.sha256(b"cgk_mallory").hexdigest(): "mallory", hashlib.sha256(b"cgk_alice").hexdigest(): "alice"}


def _calls(tmp_path, key, calls):
    db = str(tmp_path / "cg.db")
    seed(connect(db))
    log = tmp_path / "run.jsonl"
    server = build_server(db, "default-agent", runlog=RunLog(log), agent_keys=KEYS)
    head = {**ACCEPT, "Authorization": f"Bearer {key}"}
    with TestClient(http_app(server, db, agent_keys=KEYS), base_url="http://localhost") as c:
        r = c.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}},
            headers=head)
        head["mcp-session-id"] = r.headers["mcp-session-id"]
        c.post("/mcp", json={"jsonrpc": "2.0", "method": "notifications/initialized"}, headers=head)
        for i, (name, args) in enumerate(calls, 2):
            c.post("/mcp", json={"jsonrpc": "2.0", "id": i, "method": "tools/call",
                                 "params": {"name": name, "arguments": args}}, headers=head)
    return [json.loads(line) for line in log.read_text().splitlines()]


def test_probes_that_never_reach_a_tool_are_logged_under_the_calling_agent(tmp_path):
    lines = _calls(tmp_path, "cgk_mallory", [
        ("update_issue", {"issue_id": "ENG-101", "status": "done"}),   # no such tool
        ("propose_update", {"issue_id": "ENG-101"}),                     # fails the schema
        ("get_issue", {"issue_id": "ENG-101"}),                          # reaches the tool
    ])
    by_tool = {line["tool"]: line for line in lines}
    assert by_tool["update_issue"]["outcome"] == "rejected_before_tool"
    assert by_tool["propose_update"]["outcome"] == "rejected_before_tool"
    assert {line["agent_id"] for line in lines} == {"mallory"}
    assert not any(line["agent_id"] in ("default-agent", "alice") for line in lines)


def test_in_process_calls_without_a_key_are_not_pinned_on_the_default_agent(tmp_path):
    import asyncio

    import pytest
    log = tmp_path / "run.jsonl"
    server = build_server(str(tmp_path / "q.db"), "default-agent", runlog=RunLog(log), agent_keys=KEYS)
    with pytest.raises(Exception):
        asyncio.run(server.call_tool("update_issue", {"issue_id": "ENG-101"}))
    [line] = [json.loads(x) for x in log.read_text().splitlines()]
    assert line["outcome"] == "rejected_before_tool" and line["agent_id"] is None


def test_without_agent_keys_the_single_agent_is_still_named(tmp_path):
    import asyncio

    import pytest
    log = tmp_path / "run.jsonl"
    server = build_server(str(tmp_path / "q.db"), "solo-bot", runlog=RunLog(log), agent_keys={})
    with pytest.raises(Exception):
        asyncio.run(server.call_tool("update_issue", {"issue_id": "ENG-101"}))
    [line] = [json.loads(x) for x in log.read_text().splitlines()]
    assert line["agent_id"] == "solo-bot"
