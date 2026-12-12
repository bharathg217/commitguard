"""Regressions for adversarial review round 1 (12 Dec 2026). Each test is an attack that
worked, or a variant of one; it must stay defended."""

import pytest

from commitguard.review import ReviewerClient, SqliteReviewerTracker
from commitguard.store import (
    MAX_PENDING_PER_AGENT,
    MAX_PENDING_PER_AGENT_ISSUE,
    AgentClient,
    connect,
    prepare_comment,
)
from commitguard.trackers import SqliteAgentTracker


# --- a08: mention defusing bypassed by splitting backticks or HTML entities ----------
@pytest.mark.parametrize("body", ["`a @octocat b`", "x `@octocat y", "&#64;octocat", "&#x40;octocat",
                                  "&commat;octocat", "@dependabot recreate", "(@octocat)"])
def test_no_mention_survives(body):
    out = prepare_comment(body)
    assert "@octocat" not in out and "@dependabot" not in out
    assert "&#64;" not in out and "&#x40;" not in out.lower() and "&commat;" not in out


def test_email_addresses_are_left_alone():
    assert prepare_comment("mail a@b.com") == "mail a@b.com"


# --- a09: slash commands hidden behind Unicode line breaks or invisible characters ---
@pytest.mark.parametrize("body", ["ok /close", "ok /assign", "ok\x85/lgtm", "⁠/close",
                                  "﻿/close", "／close this", "ok\n.deploy prod"])
def test_hidden_or_lookalike_commands_are_refused(body):
    with pytest.raises(ValueError):
        prepare_comment(body)


# --- critic C7: bots that match a trigger anywhere in the comment ---------------------
@pytest.mark.parametrize("body", ["please /approve this", "LGTM, /merge when green", "ship it (/deploy)",
                                  "ok /commitguard approve p_1"])
def test_known_bot_triggers_are_refused_anywhere(body):
    with pytest.raises(ValueError, match="bot command"):
        prepare_comment(body)


@pytest.mark.parametrize("body", ["see the /docs folder", "path src/close.py", "ratio 1/approve? no: 1/2",
                                  "the deploy.sh script"])
def test_ordinary_paths_are_not_mistaken_for_triggers(body):
    assert prepare_comment(body)


def test_extra_triggers_from_config(monkeypatch):
    monkeypatch.setenv("COMMITGUARD_COMMENT_TRIGGERS", "/shipit")
    with pytest.raises(ValueError):
        prepare_comment("please /shipit")


# --- a10: one agent flooding the queue or blocking an issue for everyone else --------
def seeded(tmp_path):
    from commitguard.demo import seed
    conn = connect(tmp_path / "q.db")
    seed(conn)
    return conn


def test_one_agent_cannot_block_an_issue_for_another(tmp_path):
    conn = seeded(tmp_path)
    noisy = AgentClient(conn, SqliteAgentTracker(conn), "noisy")
    for _ in range(MAX_PENDING_PER_AGENT_ISSUE):
        noisy.propose("ENG-101", {"owner": "mei"}, "r", ["e"], "r1")
    with pytest.raises(ValueError, match="you already have"):
        noisy.propose("ENG-101", {"owner": "mei"}, "r", ["e"], "r1")
    good = AgentClient(conn, SqliteAgentTracker(conn), "good")
    assert good.propose("ENG-101", {"status": "done"}, "merged", ["pr/1"], "r2")["state"] == "pending"


def test_one_agent_cannot_flood_the_whole_queue(tmp_path):
    conn = seeded(tmp_path)
    for i in range(MAX_PENDING_PER_AGENT):
        conn.execute("INSERT INTO proposals (id, issue_id, agent_id, run_id, changes, rationale, evidence,"
                     " created_at) VALUES (?, ?, 'noisy', 'r', '{}', 'r', '[]', '2026-12-12T00:00:00')",
                     (f"p_flood{i}", f"X-{i}"))
    conn.commit()
    noisy = AgentClient(conn, SqliteAgentTracker(conn), "noisy")
    with pytest.raises(ValueError, match=f"{MAX_PENDING_PER_AGENT} pending"):
        noisy.propose("ENG-101", {"owner": "mei"}, "r", ["e"], "r1")


# --- a06: a failed read during approval left the proposal stuck in 'applying' --------
def test_failed_read_during_approval_releases_the_claim(tmp_path):
    conn = seeded(tmp_path)
    AgentClient(conn, SqliteAgentTracker(conn), "bot").propose("ENG-101", {"owner": "mei"}, "r", ["e"], "r1")

    class Broken(SqliteReviewerTracker):
        def get(self, issue_id):
            raise PermissionError("GitHub redirected (repo transferred)")

    r = ReviewerClient(conn, Broken(conn), "priya")
    pid = r.pending()[0]["id"]
    with pytest.raises(PermissionError):
        r.approve(pid)
    assert r.pending()[0]["state"] == "pending"
