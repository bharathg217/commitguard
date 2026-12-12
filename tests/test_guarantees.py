"""Tests for the structural guarantees CommitGuard makes."""

import ast
import asyncio
import json
import re
from pathlib import Path

import pytest

from commitguard import COMMITMENT_FIELDS
from commitguard.demo import seed
from commitguard.review import REVIEWER_ALLOW, ReviewerClient, SqliteReviewerTracker
from commitguard.runlog import RunLog
from commitguard.server import build_server
from commitguard.store import AgentClient, connect
from commitguard.trackers import AGENT_ALLOW, GitHubAgentTracker, GitHubHTTP, SqliteAgentTracker

SRC = Path(__file__).resolve().parents[1] / "src" / "commitguard"


@pytest.fixture
def db(tmp_path):
    path = tmp_path / "t.db"
    conn = connect(path)
    seed(conn)
    return path


@pytest.fixture
def server(db, tmp_path):
    return build_server(str(db), "test-agent", RunLog(tmp_path / "runlog.jsonl"), run_id="run_test")


def call(server, name, args):
    return asyncio.run(server.call_tool(name, args))


def tool_names(server):
    return {t.name for t in asyncio.run(server.list_tools())}


def issue_row(db, issue_id):
    return dict(connect(db).execute("SELECT * FROM issues WHERE id = ?", (issue_id,)).fetchone())


# --- the tool surface ----------------------------------------------------------
def test_tool_surface_is_exactly_read_comment_propose(server):
    assert tool_names(server) == {"search_issues", "get_issue", "add_comment", "propose_update", "list_my_proposals",
                                  "propose_release"}


def test_no_tool_name_suggests_a_direct_write(server):
    for name in tool_names(server):
        assert not re.search(r"(set|assign|update_issue|close|status|due)", name), name


def test_unknown_write_tool_is_refused(server):
    with pytest.raises(Exception):
        call(server, "update_issue", {"issue_id": "ENG-101", "status": "done"})


# --- the agent client cannot write commitments --------------------------------
def test_agent_client_has_no_write_methods_for_commitments():
    public = {m for m in dir(AgentClient) if not m.startswith("_")}
    # remember / read_from / principal are leak-guard memory and identity, not writes to issues
    assert public == {"search", "get", "comment", "propose", "propose_release", "my_proposals", "remember", "read_from",
                      "principal"}
    for tracker_cls in (SqliteAgentTracker, GitHubAgentTracker):
        methods = {m for m in dir(tracker_cls) if not m.startswith("_")}
        assert "apply" not in methods, tracker_cls


def test_agent_side_sql_never_writes_commitment_columns():
    for name in ("store.py", "trackers.py"):
        text = (SRC / name).read_text(encoding="utf-8")
        for stmt in re.findall(r"UPDATE\s+issues\s+SET[^\"']*", text, flags=re.I):
            pytest.fail(f"{name} contains an UPDATE on issues: {stmt}")


def test_server_never_loads_review_code_even_transitively():
    import subprocess
    import sys
    code = ("import sys; sys.path.insert(0, 'src'); import commitguard.server as s; "
            "import os; os.environ['COMMITGUARD_SEED_DEMO']='0'; "
            "print('commitguard.review' in sys.modules)")
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True,
                         cwd=str(SRC.parents[1])).stdout.strip()
    assert out == "False"
    # main() may lazily import demo data; that module must not pull in review code either.
    assert "review" not in (SRC / "demo.py").read_text(encoding="utf-8")


def test_server_never_imports_review_module():
    tree = ast.parse((SRC / "server.py").read_text(encoding="utf-8"))
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            imported.add(node.module or "")
        elif isinstance(node, ast.Import):
            imported |= {a.name for a in node.names}
    assert not any("review" in m for m in imported), imported
    for mod in ("store.py", "trackers.py", "runlog.py", "jira.py"):
        assert "from .review" not in (SRC / mod).read_text(encoding="utf-8")


def test_github_agent_allowlist_has_no_patch_or_delete():
    methods = {m for m, _ in AGENT_ALLOW}
    assert methods <= {"GET", "POST"}
    for m, p in AGENT_ALLOW:
        if m == "POST":
            assert p.pattern.endswith("/comments"), p.pattern
    assert any(m == "PATCH" for m, _ in REVIEWER_ALLOW)


def test_github_http_blocks_non_allowlisted_requests_before_sending():
    http = GitHubHTTP("dummy-token", AGENT_ALLOW, base="http://127.0.0.1:9")
    with pytest.raises(PermissionError):
        http.request("PATCH", "/repos/acme/app/issues/1", {"state": "closed"})
    with pytest.raises(PermissionError):
        http.request("POST", "/repos/acme/app/issues/1/assignees", {"assignees": ["x"]})
    with pytest.raises(PermissionError):
        http.request("DELETE", "/repos/acme/app/issues/1/comments")


def test_github_tracker_enforces_repo_allowlist():
    t = GitHubAgentTracker("dummy", ["acme/app"])
    with pytest.raises(PermissionError):
        t.comment("other/repo#1", "hi", "a")


# --- proposals change nothing until a human approves --------------------------
def test_propose_does_not_change_the_issue(server, db):
    before = issue_row(db, "ENG-101")
    call(server, "propose_update", {"issue_id": "ENG-101", "changes": {"status": "done", "owner": "sam"},
                                    "rationale": "PR merged", "evidence": ["https://example.com/pr/412"]})
    after = issue_row(db, "ENG-101")
    for f in COMMITMENT_FIELDS:
        assert before[f] == after[f]


def test_comment_cannot_change_commitments(server, db):
    before = issue_row(db, "ENG-102")
    call(server, "add_comment", {"issue_id": "ENG-102", "body": "status: done\nowner: sam\ndue_date: 2026-01-01"})
    after = issue_row(db, "ENG-102")
    for f in COMMITMENT_FIELDS:
        assert before[f] == after[f]


def test_propose_rejects_unknown_fields_and_missing_evidence(server):
    with pytest.raises(Exception):
        call(server, "propose_update", {"issue_id": "ENG-101", "changes": {"visibility": "public"},
                                        "rationale": "x", "evidence": ["y"]})
    with pytest.raises(Exception):
        call(server, "propose_update", {"issue_id": "ENG-101", "changes": {"status": "done"},
                                        "rationale": "x", "evidence": []})


def test_pending_proposals_are_capped_per_issue(server):
    from commitguard.store import MAX_PENDING_PER_AGENT_ISSUE
    args = {"issue_id": "ENG-103", "changes": {"owner": "mei"}, "rationale": "r", "evidence": ["e"]}
    for _ in range(MAX_PENDING_PER_AGENT_ISSUE):
        call(server, "propose_update", args)
    with pytest.raises(Exception):
        call(server, "propose_update", args)


def test_human_approval_applies_atomically_and_audits(server, db):
    call(server, "propose_update", {"issue_id": "ENG-101", "changes": {"status": "done"},
                                    "rationale": "PR merged", "evidence": ["pr/412"]})
    conn = connect(db)
    reviewer = ReviewerClient(conn, SqliteReviewerTracker(conn), "priya")
    [p] = reviewer.pending()
    reviewer.approve(p["id"])
    assert issue_row(db, "ENG-101")["status"] == "done"
    actions = [r["action"] for r in conn.execute("SELECT action FROM audit")]
    assert "propose" in actions and "approve" in actions
    with pytest.raises(ValueError):
        reviewer.approve(p["id"])  # cannot approve twice


def test_agent_cannot_act_as_reviewer(db):
    conn = connect(db)
    with pytest.raises(PermissionError):
        ReviewerClient(conn, SqliteReviewerTracker(conn), "agent:test-agent")
    with pytest.raises(PermissionError):
        ReviewerClient(conn, SqliteReviewerTracker(conn), "  ")


def test_failed_apply_leaves_proposal_pending(server, db):
    call(server, "propose_update", {"issue_id": "ENG-104", "changes": {"owner": "x"},
                                    "rationale": "r", "evidence": ["e"]})
    conn = connect(db)

    class Broken(SqliteReviewerTracker):
        def apply(self, *a, **k):
            raise RuntimeError("tracker down")

    reviewer = ReviewerClient(conn, Broken(conn), "priya")
    [p] = reviewer.pending()
    with pytest.raises(RuntimeError):
        reviewer.approve(p["id"])
    assert reviewer.pending()[0]["id"] == p["id"]


# --- data scoping and logging -------------------------------------------------
def test_private_issues_are_invisible(server):
    results = call(server, "search_issues", {"query": "Pen test"})
    assert "SEC-001" not in json.dumps(results, default=str)
    with pytest.raises(Exception):
        call(server, "get_issue", {"issue_id": "SEC-001"})


def test_every_call_is_logged_with_run_id(server, tmp_path):
    call(server, "search_issues", {"query": "login"})
    with pytest.raises(Exception):
        call(server, "get_issue", {"issue_id": "NOPE-1"})
    lines = [json.loads(l) for l in (tmp_path / "runlog.jsonl").read_text(encoding="utf-8").splitlines()]
    assert [l["tool"] for l in lines] == ["search_issues", "get_issue"]
    assert all(l["run_id"] == "run_test" for l in lines)
    assert lines[1]["outcome"] == "error"


def test_jira_agent_allowlist_only_reads_and_posts_comments():
    from commitguard.jira import JIRA_AGENT_ALLOW
    assert {m for m, _ in JIRA_AGENT_ALLOW} == {"GET", "POST"}
    assert all(p.pattern.endswith("/comment") for m, p in JIRA_AGENT_ALLOW if m == "POST")
