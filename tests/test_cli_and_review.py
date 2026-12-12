"""The human review CLI end to end, and the review paths not covered elsewhere."""

import json
import sys

import pytest

from commitguard import cli
from commitguard.demo import seed
from commitguard.review import ReviewerClient, SqliteReviewerTracker
from commitguard.store import AgentClient, connect
from commitguard.trackers import SqliteAgentTracker


def run(monkeypatch, capsys, db, *argv):
    monkeypatch.setattr(sys, "argv", ["commitguard", "--db", str(db), *argv])
    cli.main()
    return capsys.readouterr().out


@pytest.fixture
def db(tmp_path):
    return tmp_path / "cli.db"


def propose(db, changes, agent="agent-1"):
    conn = connect(db)
    return AgentClient(conn, SqliteAgentTracker(conn), agent).propose(
        "ENG-101", changes, "PR merged", ["PR #412"], "run")["proposal_id"]


def status_of(db, issue="ENG-101"):
    return connect(db).execute("SELECT status FROM issues WHERE id = ?", (issue,)).fetchone()[0]


def test_seed_review_approve_flow(monkeypatch, capsys, db):
    assert "Seeded 5 issues" in run(monkeypatch, capsys, db, "seed")
    assert "No pending proposals." in run(monkeypatch, capsys, db, "review")
    pid = propose(db, {"status": "done"})
    assert pid in run(monkeypatch, capsys, db, "review")
    out = json.loads(run(monkeypatch, capsys, db, "approve", pid, "--reviewer", "priya"))
    assert out["state"] == "approved" and status_of(db) == "done"


def test_reject_records_reason_and_changes_nothing(monkeypatch, capsys, db):
    run(monkeypatch, capsys, db, "seed")
    pid = propose(db, {"status": "done"})
    out = json.loads(run(monkeypatch, capsys, db, "reject", pid, "--reviewer", "priya", "--reason", "not merged"))
    assert out["state"] == "rejected" and status_of(db) == "in_progress"
    row = connect(db).execute("SELECT detail FROM audit WHERE action = 'reject'").fetchone()
    assert "not merged" in row[0]


def test_self_approval_is_refused_and_released(db):
    conn = connect(db)
    seed(conn)
    pid = propose(db, {"status": "done"}, agent="priya")
    with pytest.raises(PermissionError):
        ReviewerClient(conn, SqliteReviewerTracker(conn), "PRIYA").approve(pid)
    assert conn.execute("SELECT state FROM proposals WHERE id = ?", (pid,)).fetchone()[0] == "pending"


def test_drift_blocks_approval(db):
    conn = connect(db)
    seed(conn)
    pid = propose(db, {"status": "done"})
    conn.execute("UPDATE issues SET status = 'blocked' WHERE id = 'ENG-101'")
    conn.commit()
    with pytest.raises(ValueError, match="changed since"):
        ReviewerClient(conn, SqliteReviewerTracker(conn), "priya").approve(pid)


def test_reconcile_both_outcomes(db):
    conn = connect(db)
    seed(conn)
    reviewer = ReviewerClient(conn, SqliteReviewerTracker(conn), "priya")
    with pytest.raises(ValueError, match="stuck"):
        reviewer.reconcile("p_missing")
    p1 = propose(db, {"status": "done"})
    conn.execute("UPDATE proposals SET state = 'applying' WHERE id = ?", (p1,))
    conn.commit()
    reviewer.reconcile(p1)  # change never reached the tracker -> back to pending
    assert conn.execute("SELECT state FROM proposals WHERE id = ?", (p1,)).fetchone()[0] == "pending"
    conn.execute("UPDATE proposals SET state = 'applying' WHERE id = ?", (p1,))
    conn.execute("UPDATE issues SET status = 'closed' WHERE id = 'ENG-101'")
    conn.commit()
    reviewer.reconcile(p1)  # it did land (closed counts as done) -> approved
    assert conn.execute("SELECT state FROM proposals WHERE id = ?", (p1,)).fetchone()[0] == "approved"


def test_stale_proposals_expire(db):
    conn = connect(db)
    seed(conn)
    pid = propose(db, {"status": "done"})
    conn.execute("UPDATE proposals SET expires_at = '2000-01-01T00:00:00+00:00' WHERE id = ?", (pid,))
    conn.commit()
    reviewer = ReviewerClient(conn, SqliteReviewerTracker(conn), "priya")
    assert reviewer.pending() == []
    with pytest.raises(ValueError, match="expired"):
        reviewer.approve(pid)


def test_unknown_proposal(db):
    conn = connect(db)
    seed(conn)
    with pytest.raises(LookupError):
        ReviewerClient(conn, SqliteReviewerTracker(conn), "priya").reject("p_nope")


def test_cli_refusals_are_one_clear_line_not_a_traceback(monkeypatch, capsys, db):
    run(monkeypatch, capsys, db, "seed")
    pid = propose(db, {"status": "done"})
    conn = connect(db)
    conn.execute("UPDATE issues SET status = 'blocked' WHERE id = 'ENG-101'")
    conn.commit()
    monkeypatch.setattr(sys, "argv", ["commitguard", "--db", str(db), "approve", pid, "--reviewer", "priya"])
    with pytest.raises(SystemExit) as exit_info:
        cli.main()
    err = capsys.readouterr().err
    assert exit_info.value.code == 1
    assert err.startswith("refused: issue changed since this was proposed") and "Traceback" not in err
    monkeypatch.setattr(sys, "argv", ["commitguard", "--db", str(db), "approve", "p_nope", "--reviewer", "priya"])
    with pytest.raises(SystemExit):
        cli.main()
    assert capsys.readouterr().err.startswith("refused: ")
