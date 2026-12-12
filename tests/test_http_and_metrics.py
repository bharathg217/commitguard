"""HTTP transport, operational endpoints and metrics."""

import json

import pytest
from starlette.testclient import TestClient

from commitguard.demo import seed
from commitguard.metrics import BUCKETS, METRICS, Metrics
from commitguard.runlog import RunLog
from commitguard.server import build_server, http_app
from commitguard.store import connect

ACCEPT = {"Accept": "application/json, text/event-stream"}


@pytest.fixture
def db(tmp_path):
    path = str(tmp_path / "cg.db")
    seed(connect(path))
    return path


@pytest.fixture
def client(db, tmp_path):
    METRICS.reset()
    server = build_server(db, "http-agent", runlog=RunLog(tmp_path / "run.jsonl"))
    with TestClient(http_app(server, db), base_url="http://localhost:8080") as c:
        yield c


def rpc(c, method, params=None, id_=1, session=None):
    headers = dict(ACCEPT)
    if session:
        headers["mcp-session-id"] = session
    return c.post("/mcp", json={"jsonrpc": "2.0", "id": id_, "method": method, "params": params or {}},
                  headers=headers)


def initialize(c):
    r = rpc(c, "initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                              "clientInfo": {"name": "test", "version": "1"}})
    assert r.status_code == 200, r.text
    sid = r.headers.get("mcp-session-id")
    c.post("/mcp", json={"jsonrpc": "2.0", "method": "notifications/initialized"},
           headers={**ACCEPT, "mcp-session-id": sid})
    return sid


def test_health_and_ready(client):
    assert client.get("/healthz").text == "ok\n"
    r = client.get("/readyz")
    assert r.status_code == 200 and r.headers["cache-control"] == "no-store"


def test_ready_fails_when_database_is_missing(tmp_path):
    server = build_server(str(tmp_path / "x.db"), "a", runlog=RunLog(None))
    with TestClient(http_app(server, str(tmp_path / "missing.db")), base_url="http://localhost") as c:
        assert c.get("/readyz").status_code == 503


def test_mcp_over_http_lists_only_safe_tools(client):
    sid = initialize(client)
    r = rpc(client, "tools/list", id_=2, session=sid)
    names = {t["name"] for t in r.json()["result"]["tools"]}
    assert names == {"search_issues", "get_issue", "add_comment", "propose_update", "list_my_proposals",
                     "propose_release"}


def test_tool_calls_are_counted_in_metrics(client):
    sid = initialize(client)
    rpc(client, "tools/call", {"name": "get_issue", "arguments": {"issue_id": "ENG-101"}}, 3, sid)
    rpc(client, "tools/call", {"name": "update_issue", "arguments": {"issue_id": "ENG-101"}}, 4, sid)
    text = client.get("/metrics").text
    assert 'commitguard_tool_calls_total{tool="get_issue",outcome="ok"} 1' in text
    assert 'commitguard_tool_calls_total{tool="_unknown",outcome="rejected_before_tool"} 1' in text
    assert 'commitguard_tool_latency_seconds_count{tool="get_issue"} 1' in text
    assert "commitguard_build_info" in text


def test_foreign_host_header_is_refused(db):
    server = build_server(db, "a", runlog=RunLog(None))
    with TestClient(http_app(server, db), base_url="http://evil.example") as c:
        assert rpc(c, "tools/list").status_code in (400, 421)
        assert c.get("/healthz").status_code == 200  # ops endpoints stay reachable for probes


def test_oversized_body_is_refused(client):
    sid = initialize(client)
    r = client.post("/mcp", content=b'{"x":"' + b"A" * (300 * 1024) + b'"}',
                    headers={**ACCEPT, "content-type": "application/json", "mcp-session-id": sid})
    assert r.status_code == 413


def test_metrics_can_be_disabled(db):
    server = build_server(db, "a", runlog=RunLog(None))
    with TestClient(http_app(server, db, metrics=False), base_url="http://localhost") as c:
        assert c.get("/metrics").status_code != 200


def test_histogram_is_cumulative_and_label_safe():
    m = Metrics()
    m.observe({"tool": 'x"\ny', "outcome": "ok", "latency_ms": 3})
    text = m.render("1")
    assert 'tool="x\\" y"' in text
    lines = [l for l in text.splitlines() if l.startswith("commitguard_tool_latency_seconds_bucket")]
    counts = [int(l.rsplit(" ", 1)[1]) for l in lines]
    assert counts == sorted(counts) and counts[-1] == 1 and len(lines) == len(BUCKETS) + 1


def test_client_chosen_tool_names_cannot_grow_metrics_forever():
    m = Metrics()
    for i in range(1000):
        m.observe({"tool": f"t{i}", "outcome": "rejected_before_tool", "latency_ms": None})
    assert len(m.calls) <= Metrics.MAX_SERIES + 1


def test_stderr_runlog_has_severity(capsys):
    RunLog("-").write({"tool": "get_issue", "outcome": "error"})
    line = json.loads(capsys.readouterr().err)
    assert line["severity"] == "WARNING" and line["tool"] == "get_issue"


def test_concurrent_tool_calls_are_correct(db, tmp_path):
    """Regression: found by scripts/loadtest.py. Concurrent calls on the shared SQLite connection
    returned wrong 'not found' answers and InterfaceErrors before calls were serialized."""
    import asyncio
    import threading

    server = build_server(db, "conc", runlog=RunLog(tmp_path / "c.jsonl"))
    failures = []

    def hammer():
        loop = asyncio.new_event_loop()
        try:
            for _ in range(40):
                for issue in ("ENG-101", "ENG-102", "ENG-103"):
                    try:
                        loop.run_until_complete(server.call_tool("get_issue", {"issue_id": issue}))
                    except Exception as exc:  # noqa: BLE001
                        failures.append(f"{issue}: {exc}")
        finally:
            loop.close()

    threads = [threading.Thread(target=hammer) for _ in range(8)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert failures == []


def test_metrics_tool_list_matches_the_server(db):
    import asyncio

    from commitguard.metrics import TOOLS

    server = build_server(db, "a", runlog=RunLog(None))
    assert {t.name for t in asyncio.run(server.list_tools())} == TOOLS


def test_made_up_tool_names_share_one_series():
    from commitguard.metrics import TOOLS

    m = Metrics(TOOLS)
    for i in range(500):
        m.observe({"tool": f"evil_{i}", "outcome": "rejected_before_tool", "latency_ms": None})
    m.observe({"tool": "get_issue", "outcome": "ok", "latency_ms": 1})
    assert set(m.calls) == {("_unknown", "rejected_before_tool"), ("get_issue", "ok")}


@pytest.mark.parametrize("name", ["with space.db", "hash#name.db", "q?mark.db", "pct%20.db"])
def test_ready_works_for_unusual_database_paths(tmp_path, name):
    import os

    if os.name == "nt" and "?" in name:
        pytest.skip("'?' is not allowed in Windows file names")
    path = str(tmp_path / name)
    seed(connect(path))
    server = build_server(path, "a", runlog=RunLog(None))
    with TestClient(http_app(server, path), base_url="http://localhost") as c:
        assert c.get("/readyz").status_code == 200
