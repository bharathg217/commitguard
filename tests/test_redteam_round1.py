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


@pytest.mark.parametrize("body", ["see the /docs folder", "the deploy.sh script",
                                  "details: https://ci.example.com/runs/123", "see src/opener.go"])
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


# --- a01/a02/a03: normalized fields hid real changes made by a person -----------------
def test_github_close_with_stale_status_label_is_drift(tmp_path):
    from commitguard.review import GitHubReviewerTracker
    from commitguard.trackers import GitHubAgentTracker
    from test_redteam_regressions import ISSUE, FakeHTTP
    conn = connect(tmp_path / "q.db")
    a = AgentClient(conn, GitHubAgentTracker("t", ["acme/app"], http_cls=FakeHTTP), "bot")
    a.propose("acme/app#7", {"status": "open"}, "reopen", ["e"], "r1")
    original = dict(ISSUE)
    ISSUE["state"] = "closed"  # a person closed it; the status: label still says the same thing
    try:
        r = ReviewerClient(conn, GitHubReviewerTracker("rt", ["acme/app"], http_cls=FakeHTTP), "x")
        with pytest.raises(ValueError, match="changed since"):
            r.approve(r.pending()[0]["id"])
    finally:
        ISSUE.clear()
        ISSUE.update(original)


def test_github_co_assignee_swap_is_drift(tmp_path):
    from commitguard.review import GitHubReviewerTracker
    from commitguard.trackers import GitHubAgentTracker
    from test_redteam_regressions import ISSUE, FakeHTTP
    original = dict(ISSUE)
    ISSUE.update(assignee={"login": "alice"}, assignees=[{"login": "alice"}, {"login": "bob"}])
    try:
        conn = connect(tmp_path / "q.db")
        a = AgentClient(conn, GitHubAgentTracker("t", ["acme/app"], http_cls=FakeHTTP), "bot")
        a.propose("acme/app#7", {"owner": "eve"}, "owns it", ["e"], "r1")
        ISSUE["assignees"] = [{"login": "alice"}, {"login": "carol"}]  # first assignee unchanged
        r = ReviewerClient(conn, GitHubReviewerTracker("rt", ["acme/app"], http_cls=FakeHTTP), "x")
        with pytest.raises(ValueError, match="changed since"):
            r.approve(r.pending()[0]["id"])
    finally:
        ISSUE.clear()
        ISSUE.update(original)


def test_jira_move_within_the_same_status_category_is_drift(tmp_path):
    from commitguard.jira import JiraAgentTracker
    from commitguard.review import JiraReviewerTracker
    from test_jira_backend import BASE, FakeJira, issue
    FakeJira.state = {}
    conn = connect(tmp_path / "q.db")
    a = AgentClient(conn, JiraAgentTracker(BASE, "bot@acme.dev", "t", ["ENG"], http_cls=FakeJira), "bot")
    a.propose("ENG-7", {"status": "done"}, "fixed", ["e"], "r1")
    moved = issue(status="On Hold - Legal", cat="indeterminate")  # still "in_progress" after mapping
    moved["fields"]["status"]["id"] = "10077"
    FakeJira.state["issue"] = moved
    r = ReviewerClient(conn, JiraReviewerTracker(BASE, "me@acme.dev", "t", ["ENG"], http_cls=FakeJira), "x")
    with pytest.raises(ValueError, match="changed since"):
        r.approve(r.pending()[0]["id"])
    FakeJira.state = {}


# --- a04: agent token and reviewer token belong to the same account ------------------
def test_same_account_cannot_approve_its_own_agents_proposal(tmp_path):
    from commitguard.review import GitHubReviewerTracker
    from commitguard.trackers import GitHubAgentTracker
    from test_redteam_regressions import FakeHTTP
    conn = connect(tmp_path / "q.db")
    a = AgentClient(conn, GitHubAgentTracker("t", ["acme/app"], http_cls=FakeHTTP), "my-assistant")
    a.propose("acme/app#7", {"owner": "mei"}, "owns it", ["e"], "r1")
    # The reviewer runs with the very same token (so the same GitHub account).
    r = ReviewerClient(conn, GitHubReviewerTracker("t", ["acme/app"], http_cls=FakeHTTP), "x")
    with pytest.raises(PermissionError, match="same account"):
        r.approve(r.pending()[0]["id"])
    assert r.pending()[0]["state"] == "pending"


# --- a11: private content laundered into a public title ------------------------------
def test_title_written_after_a_private_read_needs_explicit_acknowledgement(tmp_path):
    from commitguard.review import GitHubReviewerTracker
    from commitguard.trackers import GitHubAgentTracker
    from test_leak_guard import FakeGH
    FakeGH.sent, FakeGH.fail_meta = [], False
    conn = connect(tmp_path / "q.db")
    a = AgentClient(conn, GitHubAgentTracker("t", ["acme/app", "acme/secret"], http_cls=FakeGH), "bot")
    a.get("acme/secret#3")
    a.propose("acme/app#1", {"title": "Typo in README (acquiring Initech Q1)"}, "typo", ["e"], "r1")
    r = ReviewerClient(conn, GitHubReviewerTracker("rt", ["acme/app", "acme/secret"], http_cls=FakeGH), "x")
    [p] = r.pending()
    assert p["leak_sources"] == ["github:github.com/acme/secret"]
    with pytest.raises(PermissionError, match="allow-leak"):
        r.approve(p["id"])
    assert not [s for s in FakeGH.sent if s[0] == "PATCH"]
    r.approve(p["id"], allow_leak=True)  # a person looked and decided
    assert [s for s in FakeGH.sent if s[0] == "PATCH"]


# --- a12: the leak guard forgot everything on restart or in a second process ---------
def test_leak_memory_survives_a_new_process(tmp_path):
    from commitguard.trackers import GitHubAgentTracker
    from test_leak_guard import FakeGH
    FakeGH.sent, FakeGH.fail_meta = [], False
    first = AgentClient(connect(tmp_path / "q.db"),
                        GitHubAgentTracker("t", ["acme/app", "acme/secret"], http_cls=FakeGH), "bot")
    first.get("acme/secret#3")
    del first  # the server restarts
    second = AgentClient(connect(tmp_path / "q.db"),
                         GitHubAgentTracker("t", ["acme/app", "acme/secret"], http_cls=FakeGH), "bot")
    assert second.comment("acme/app#1", "summary", "r2")["state"] == "held"


def test_leak_memory_is_per_agent(tmp_path):
    from commitguard.trackers import GitHubAgentTracker
    from test_leak_guard import FakeGH
    FakeGH.sent, FakeGH.fail_meta = [], False
    conn = connect(tmp_path / "q.db")
    t = GitHubAgentTracker("t", ["acme/app", "acme/secret"], http_cls=FakeGH)
    AgentClient(conn, t, "team-a-bot").get("acme/secret#3")
    other = AgentClient(conn, t, "team-b-bot")
    assert "comment_id" in other.comment("acme/app#1", "summary", "r1")


# --- a13: Jira security levels, restricted comments and service desks ----------------
def test_jira_security_level_and_service_desk_are_separate_audiences(tmp_path):
    from commitguard.jira import JiraAgentTracker
    from test_jira_backend import BASE, FakeJira, issue
    FakeJira.state, FakeJira.sent = {}, []
    secured = issue()
    secured["fields"]["security"] = {"id": "10500"}
    FakeJira.state["issue"] = secured
    conn = connect(tmp_path / "q.db")
    a = AgentClient(conn, JiraAgentTracker(BASE, "bot@acme.dev", "t", ["ENG"], http_cls=FakeJira), "bot")
    a.get("ENG-7")
    FakeJira.state["issue"] = issue()  # same project, no security level
    assert a.comment("ENG-7", "summary", "r1")["state"] == "held"
    desk = issue()
    desk["fields"]["project"] = {"key": "ENG", "projectTypeKey": "service_desk"}
    FakeJira.state["issue"] = desk
    b = AgentClient(conn, JiraAgentTracker(BASE, "bot@acme.dev", "t", ["ENG"], http_cls=FakeJira), "bot2")
    b.get("ENG-7")  # read the desk ticket itself: private to the project
    assert b.comment("ENG-7", "reply", "r1")["state"] == "held"  # a REST comment can reach the customer
    FakeJira.state = {}


def test_comment_bodies_are_kept_in_the_audit(tmp_path):
    conn = seeded(tmp_path)
    AgentClient(conn, SqliteAgentTracker(conn), "bot").comment("ENG-101", "status: fixed", "r1")
    [detail] = [r[0] for r in conn.execute("SELECT detail FROM audit WHERE action = 'comment'")]
    assert '"body": "status: fixed"' in detail


# --- agent keys, in process --------------------------------------------------------------
def test_tool_calls_without_a_key_are_refused_and_logged(tmp_path):
    import asyncio
    import hashlib
    import json

    from commitguard.runlog import RunLog
    from commitguard.server import build_server
    log_path = tmp_path / "run.jsonl"
    keys = {hashlib.sha256(b"cgk_x").hexdigest(): "ci-bot"}
    server = build_server(str(tmp_path / "q.db"), "default", runlog=RunLog(str(log_path)), agent_keys=keys)
    with pytest.raises(Exception):  # the SDK wraps the refusal; the run log has the reason
        asyncio.run(server.call_tool("search_issues", {"query": "x"}))
    lines = [json.loads(l) for l in log_path.read_text().splitlines()]
    assert any(l.get("outcome") == "unauthenticated" and "agent key" in l["error"] for l in lines)


def test_http_door_refuses_without_a_key(tmp_path):
    import asyncio
    import hashlib

    import httpx2

    from commitguard.server import build_server, http_app
    keys = {hashlib.sha256(b"cgk_x").hexdigest(): "ci-bot"}
    server = build_server(str(tmp_path / "q.db"), "default", agent_keys=keys)
    app = http_app(server, str(tmp_path / "q.db"), ["testserver"], agent_keys=keys)

    async def go():
        async with httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app), base_url="http://testserver") as c:
            no = await c.post("/mcp", json={})
            wrong = await c.post("/mcp", json={}, headers={"Authorization": "Bearer cgk_y"})
            health = await c.get("/healthz")
            return no.status_code, wrong.status_code, health.status_code

    assert asyncio.run(go()) == (401, 401, 200)


def test_routed_principal_and_failed_identity_lookup(tmp_path):
    from commitguard.jira import JiraAgentTracker, RoutedAgentTracker
    from commitguard.trackers import GitHubAgentTracker
    from test_jira_backend import BASE, FakeJira
    from test_leak_guard import FakeGH
    gh = GitHubAgentTracker("t", ["acme/app"], http_cls=FakeGH)
    jira = JiraAgentTracker(BASE, "bot@acme.dev", "t", ["ENG"], http_cls=FakeJira)
    assert RoutedAgentTracker(github=gh, jira=jira).principal() == "github:agent-bot,jira:bot-1"

    class NoUser(FakeGH):
        def request(self, method, path, body=None):
            if path == "/user":
                raise RuntimeError("GitHub API 500")
            return super().request(method, path, body)

    assert GitHubAgentTracker("t", ["acme/app"], http_cls=NoUser).principal() is None
