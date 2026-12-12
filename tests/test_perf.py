"""Performance budgets for the hot paths.

In a normal test run these execute once as plain tests. The CI perf job runs them with
`--benchmark-enable` and the budgets below become a gate: a change that makes a hot path
slower than its budget fails the build. Budgets are generous on purpose (shared CI runners
are noisy); they catch regressions of an order of magnitude, not a few percent.
"""

import asyncio

import pytest

from commitguard.demo import seed
from commitguard.runlog import RunLog
from commitguard.server import build_server
from commitguard.store import AgentClient, connect, prepare_comment, validate_changes
from commitguard.trackers import SqliteAgentTracker, sanitize_search_text

# Mean time per call, in seconds.
BUDGET = {
    "validate_changes": 0.0005,
    "prepare_comment": 0.001,
    "sanitize_search": 0.0005,
    "propose_sqlite": 0.02,
    "tool_round_trip": 0.03,
}


def within_budget(benchmark, name):
    stats = getattr(benchmark, "stats", None)
    if stats is None or getattr(benchmark, "disabled", False):
        return  # benchmarks disabled: correctness only
    mean = stats.stats.mean
    assert mean < BUDGET[name], f"{name}: mean {mean * 1000:.3f} ms is over its {BUDGET[name] * 1000:.1f} ms budget"


@pytest.fixture
def db(tmp_path):
    path = tmp_path / "perf.db"
    seed(connect(path))
    return path


def test_validate_changes_speed(benchmark):
    out = benchmark(validate_changes, {"status": "done", "owner": "priya", "due_date": "2026-12-31"})
    assert out["status"] == "done"
    within_budget(benchmark, "validate_changes")


def test_prepare_comment_speed(benchmark):
    body = "Merged in #412. cc @priya @ravi\n" * 40
    assert "@\u200bpriya" in benchmark(prepare_comment, body)
    within_budget(benchmark, "prepare_comment")


def test_sanitize_search_speed(benchmark):
    assert benchmark(sanitize_search_text, "login timeout repo:evil/x OR is:private (sso)") == "login timeout sso"
    within_budget(benchmark, "sanitize_search")


def test_propose_speed(benchmark, db):
    conn = connect(db)
    client = AgentClient(conn, SqliteAgentTracker(conn), "perf")

    def propose_then_clear():
        r = client.propose("ENG-101", {"status": "done"}, "PR merged", ["PR #412"], "perf")
        conn.execute("DELETE FROM proposals")
        conn.commit()
        return r

    assert benchmark(propose_then_clear)["state"] == "pending"
    within_budget(benchmark, "propose_sqlite")


def test_tool_round_trip_speed(benchmark, db):
    server = build_server(str(db), "perf", RunLog(None), run_id="perf")
    loop = asyncio.new_event_loop()
    try:
        result = benchmark(lambda: loop.run_until_complete(server.call_tool("get_issue", {"issue_id": "ENG-101"})))
    finally:
        loop.close()
    assert "ENG-101" in str(result)
    within_budget(benchmark, "tool_round_trip")
