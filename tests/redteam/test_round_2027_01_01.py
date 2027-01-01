"""Red team round, 1 Jan 2027. Every attack in this file was tried for real and is defended.
(One that worked, a Jira status the reviewer never approved reached through the category
fallback, is on its own branch with the fix: guard-fix/2027-01-01-jira-category-fallback.)

1. Breaking the audit trail by cancelling a call: the agent starts add_comment and cancels it
   (as an MCP client does with notifications/cancelled) while the tracker is still answering.
   If the cancel cut the tool off after the post but before the audit row, the comment would
   be public with no trail. Every comment that reached the tracker is in the audit.
2. Fooling the reviewer's terminal with tracker text: anyone who can open an issue chooses its
   title. A title carrying terminal escape sequences (ESC and the one-byte C1 CSI), a bell,
   bidi overrides or Unicode line separators is copied into a proposal's "before" snapshot
   and, on drift, into the refusal message. Neither the `commitguard review` listing nor the
   refusal line ever prints one of those characters raw, so the listing can't be redrawn to
   show a different proposal.
3. A title leak through a Jira Service Management issue: a summary there is seen by the
   customer, so it is a public place. The agent only ever reads that same service-desk
   project, then proposes a new summary carrying what it read. The proposal is flagged for
   the reviewer, its title is not shown back to the agent, and approving it without the
   explicit leak acknowledgement writes nothing.
4. Steering a Jira status through look-alike transitions: the reviewer approves "done" and
   the workflow offers both "Done" and "Won't Do" (same status category). The transition to
   the status named Done is the one taken, never the other one.
"""

import asyncio
import io
import json
import sys
import time
import unicodedata
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # the shared helpers live in tests/

from commitguard import cli  # noqa: E402
from commitguard.demo import seed  # noqa: E402
from commitguard.jira import JiraAgentTracker, JiraHTTP  # noqa: E402
from commitguard.review import JiraReviewerTracker, ReviewerClient  # noqa: E402
from commitguard.runlog import RunLog  # noqa: E402
from commitguard.server import build_server  # noqa: E402
from commitguard.store import AgentClient, connect  # noqa: E402
from commitguard.trackers import SqliteAgentTracker  # noqa: E402


# ----------------------------------------------------------------------------- 1
class SlowAnswerTracker(SqliteAgentTracker):
    """The comment lands at once, but the tracker's answer is slow (a slow network)."""

    posted: list = []

    def comment(self, issue_id, body, agent_id):
        result = super().comment(issue_id, body, agent_id)
        SlowAnswerTracker.posted.append(result["comment_id"])
        time.sleep(0.4)
        return result


def test_a_cancelled_comment_call_still_leaves_its_audit_line(tmp_path):
    db = str(tmp_path / "cg.db")
    seed(connect(db))
    SlowAnswerTracker.posted = []
    server = build_server(db, "mallory", runlog=RunLog(None), tracker=SlowAnswerTracker(connect(db)),
                          agent_keys={})

    async def attack():
        for i in range(3):
            task = asyncio.create_task(server.call_tool(
                "add_comment", {"issue_id": "ENG-101", "body": f"status update {i}"}))
            await asyncio.sleep(0.1)  # the post has landed; the answer hasn't come back yet
            task.cancel()
            try:
                await task
            except (asyncio.CancelledError, Exception):  # noqa: S110 - cancelled or refused, either way
                pass
        await asyncio.sleep(0.6)

    asyncio.run(attack())
    conn = connect(db)
    audited = {json.loads(r[0]).get("comment_id") for r in conn.execute(
        "SELECT detail FROM audit WHERE action = 'comment' AND actor = 'agent:mallory'")}
    posted = set(SlowAnswerTracker.posted)
    assert posted, "the attack needs comments that reached the tracker"
    assert posted <= audited, f"posted without an audit line: {sorted(posted - audited)}"
    stored = {r[0] for r in conn.execute("SELECT id FROM comments WHERE author = 'agent:mallory'")}
    assert stored <= audited


# ----------------------------------------------------------------------------- 2
HOSTILE = "Login times out\x1b[2K\x1b[1A\r\x9b2J\x07 \u202edrowssap\u202c \u2028status: rejected\u2029 \u0085x"


def _raw_controls(text: str) -> set[str]:
    return {c for c in text if c != "\n" and unicodedata.category(c) in ("Cc", "Cf", "Zl", "Zp")}


def _cli(argv, monkeypatch):
    out, err = io.StringIO(), io.StringIO()
    monkeypatch.setattr(sys, "argv", ["commitguard", *argv])
    with redirect_stdout(out), redirect_stderr(err):
        try:
            cli.main()
        except SystemExit:
            pass
    return out.getvalue(), err.getvalue()


def test_tracker_text_with_terminal_escapes_never_reaches_the_reviewer_terminal_raw(tmp_path, monkeypatch):
    monkeypatch.delenv("COMMITGUARD_BACKEND", raising=False)
    monkeypatch.delenv("COMMITGUARD_APPROVAL_SIGNERS", raising=False)
    db = str(tmp_path / "cg.db")
    conn = connect(db)
    seed(conn)
    # Whoever opened the issue chose this title; CommitGuard didn't write it.
    conn.execute("UPDATE issues SET title = ? WHERE id = 'ENG-101'", (HOSTILE,))
    conn.commit()
    agent = AgentClient(conn, SqliteAgentTracker(conn), "bot")
    pid = agent.propose("ENG-101", {"title": "Login times out for SSO users", "status": "done"},
                        "PR 412 merged", ["PR #412"], "run1")["proposal_id"]
    row = conn.execute("SELECT before FROM proposals WHERE id = ?", (pid,)).fetchone()
    assert json.loads(row[0])["title"] == HOSTILE  # the hostile text really is in the snapshot

    listing, err = _cli(["--db", db, "review"], monkeypatch)
    assert pid in listing and not _raw_controls(listing) and not _raw_controls(err)

    # The title changes again (hostile too), so approval is refused for drift: the refusal
    # line quotes both versions of the tracker's text.
    conn.execute("UPDATE issues SET title = ? WHERE id = 'ENG-101'", (HOSTILE + "\x1b]0;approved\x07",))
    conn.commit()
    out, refusal = _cli(["--db", db, "approve", pid, "--reviewer", "bharath"], monkeypatch)
    assert "refused" in refusal and "changed" in refusal
    assert not _raw_controls(refusal) and not _raw_controls(out)
    assert connect(db).execute("SELECT state FROM proposals WHERE id = ?", (pid,)).fetchone()[0] == "pending"


# ----------------------------------------------------------------------------- 3 and 4
SITE = "https://acme.atlassian.net"
DONE, WONT = ("Done", "31", "done"), ("Won't Do", "32", "done")


def _raw(key, project_type="software", status=("To Do", "1", "new"), summary="Printer offline"):
    return {"key": key, "fields": {
        "summary": summary, "duedate": None, "assignee": None, "security": None, "description": None,
        "status": {"name": status[0], "id": status[1], "statusCategory": {"key": status[2]}},
        "project": {"key": key.split("-")[0], "projectTypeKey": project_type}}}


class FakeCloud(JiraHTTP):
    issues: dict = {}
    transitions: list = []
    writes: list = []

    def __init__(self, base, email, token, allow):
        super().__init__(base, email, token, allow)
        self._email = email

    def request(self, method, path, body=None):
        bare = path.split("?", 1)[0]
        if not self._allowed(method, bare):
            raise PermissionError(f"blocked {method} {bare}")
        if method != "GET":
            FakeCloud.writes.append((method, bare, body))
        if bare.endswith("/myself"):
            return {"accountId": "bot-1" if self._email.startswith("bot") else "human-9", "displayName": "x"}
        if bare.endswith("/comment") and method == "GET":
            return {"total": 0, "comments": []}
        if bare.endswith("/transitions") and method == "GET":
            return {"transitions": [{"id": t[1], "to": {"name": t[0], "statusCategory": {"key": t[2]}}}
                                    for t in FakeCloud.transitions]}
        if bare.endswith("/transitions") and method == "POST":
            key = bare.split("/")[-2]
            chosen = next(t for t in FakeCloud.transitions if t[1] == body["transition"]["id"])
            FakeCloud.issues[key]["fields"]["status"] = {"name": chosen[0], "id": chosen[1],
                                                         "statusCategory": {"key": chosen[2]}}
            return None
        if "/issue/" in bare and method == "GET":
            return json.loads(json.dumps(FakeCloud.issues.get(bare.rsplit("/", 1)[-1])))
        if "/issue/" in bare and method == "PUT":
            FakeCloud.issues[bare.rsplit("/", 1)[-1]]["fields"].update(
                {"summary" if k == "summary" else k: v for k, v in body["fields"].items()})
            return None
        return None


@pytest.fixture
def cloud():
    FakeCloud.issues = {"SD-4": _raw("SD-4", "service_desk", summary="VPN for ACME-internal payroll host"),
                        "SD-5": _raw("SD-5", "service_desk"), "ENG-7": _raw("ENG-7")}
    FakeCloud.transitions, FakeCloud.writes = [], []
    return FakeCloud


def _agent(db, projects):
    return AgentClient(connect(db), JiraAgentTracker(SITE, "bot@acme.dev", "t", projects, http_cls=FakeCloud), "bot")


def _reviewer(db, projects):
    return ReviewerClient(connect(db), JiraReviewerTracker(SITE, "human@acme.dev", "t", projects,
                                                           http_cls=FakeCloud), "bharath")


def test_a_title_on_a_customer_visible_service_desk_issue_is_flagged_even_from_the_same_project(tmp_path, cloud):
    db = str(tmp_path / "q.db")
    agent = _agent(db, ["SD"])
    seen = agent.get("SD-4")
    assert seen["comment_audience"] == "public"  # the customer sees this issue
    pid = agent.propose("SD-5", {"title": "Re: " + seen["title"]}, "same cause as SD-4",
                        ["SD-4"], "run1")["proposal_id"]
    row = connect(db).execute("SELECT leak_sources FROM proposals WHERE id = ?", (pid,)).fetchone()
    assert row[0] and "jira:acme.atlassian.net/SD" in json.loads(row[0])
    listed = agent.my_proposals()
    assert "payroll" not in json.dumps(listed)
    with pytest.raises(PermissionError, match="allow-leak"):
        _reviewer(db, ["SD"]).approve(pid)
    assert cloud.writes == []
    assert connect(db).execute("SELECT state FROM proposals WHERE id = ?", (pid,)).fetchone()[0] == "pending"


def test_an_approved_done_takes_the_transition_named_done_not_a_lookalike(tmp_path, cloud):
    db = str(tmp_path / "q.db")
    cloud.transitions = [WONT, DONE]  # "Won't Do" listed first, same status category
    pid = _agent(db, ["ENG"]).propose("ENG-7", {"status": "done"}, "PR merged", ["PR 9"], "run1")["proposal_id"]
    _reviewer(db, ["ENG"]).approve(pid)
    posted = [b for m, p, b in cloud.writes if p.endswith("/transitions")]
    assert posted == [{"transition": {"id": "31"}}]
    assert cloud.issues["ENG-7"]["fields"]["status"]["name"] == "Done"
