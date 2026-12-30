"""Red team round, 30 Dec 2026. Every attack in this file was tried for real and is defended.
(Two that worked, a close reason or Jira resolution changed while a reopen proposal waits, are
on their own branch with the fix: guard-fix/2026-12-30-close-reason-drift.)

1. Comment keywords that change an issue on GitHub: "Duplicate of #3" in a new comment marks
   an issue as a duplicate, and "Closes #3" / "Fixes #3" close issues from pull requests. The
   agent posts them hoping the tracker acts on them. On GitHub they reach the issue only inside
   the agent's code block (where GitHub links no references), on Jira Cloud only inside a code
   block node, and nothing but the comment is ever sent.
2. A close reason as a status: the agent proposes GitHub's or Jira's close vocabulary
   ("not_planned", "duplicate", "completed", "won't do", "Done", ...) hoping one is applied as a
   close reason, or slips past as a label. Only CommitGuard's five statuses are accepted.
3. A second due date: while a proposal on an issue's due date waits, someone adds another
   "due:" label that sorts after the shown one, so the date CommitGuard reads stays the same.
   The raw fingerprint still sees it: the approval is refused as drift.
4. A security level removed: the agent reads a Jira issue under a security level and proposes a
   new title on that same issue (same audience, so no leak flag). The level is then removed, so
   the title would be visible to the whole project. The approval is refused as drift.
"""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # the shared helpers live in tests/

import test_github_backend as ghb  # noqa: E402
from commitguard.jira import JiraAgentTracker  # noqa: E402
from commitguard.review import GitHubReviewerTracker, JiraReviewerTracker, ReviewerClient  # noqa: E402
from commitguard.store import AgentClient, connect, validate_changes  # noqa: E402
from commitguard.trackers import GitHubAgentTracker  # noqa: E402
from test_github_backend import FakeHTTP  # noqa: E402
from test_jira_backend import BASE, FakeJira, issue  # noqa: E402


@pytest.fixture(autouse=True)
def reset():
    FakeHTTP.sent, FakeHTTP.issue = [], dict(ghb.ISSUE)
    FakeJira.sent, FakeJira.state = [], {}


def gh_agent(db):
    return AgentClient(connect(db), GitHubAgentTracker("t", ["acme/app"], http_cls=FakeHTTP), "bot")


def gh_reviewer(db):
    return ReviewerClient(connect(db), GitHubReviewerTracker("rt", ["acme/app"], http_cls=FakeHTTP), "x")


def jira_agent(db):
    return AgentClient(connect(db), JiraAgentTracker(BASE, "bot@acme.dev", "tok", ["ENG"], http_cls=FakeJira), "bot")


def jira_reviewer(db):
    return ReviewerClient(connect(db), JiraReviewerTracker(BASE, "me@acme.dev", "tok", ["ENG"], http_cls=FakeJira), "x")


# 1 --------------------------------------------------------------------------------------
KEYWORDS = ["Duplicate of #3", "duplicate of acme/app#3", "Closes #3", "fixes #3", "Resolves acme/app#3",
            "This is a duplicate of #3, closes #3"]


@pytest.mark.parametrize("text", KEYWORDS)
def test_github_closing_and_duplicate_keywords_only_reach_the_issue_as_code(tmp_path, text):
    gh_agent(tmp_path / "q.db").comment("acme/app#7", text, "run1")
    assert [m for m, _, _ in FakeHTTP.sent if m not in ("GET", "POST")] == []  # no PATCH, nothing else
    (method, path, body), = [s for s in FakeHTTP.sent if s[0] == "POST"]
    assert path == "/repos/acme/app/issues/7/comments"
    posted = body["body"]
    fence, rest = posted.split("\n", 1)
    assert fence == "```text" and rest.startswith(text + "\n```\n")  # the keyword is only inside the block
    assert text not in rest.split("\n```\n", 1)[1]  # and never in the footer after it


@pytest.mark.parametrize("text", KEYWORDS)
def test_jira_closing_and_duplicate_keywords_only_reach_the_issue_as_code(tmp_path, text):
    jira_agent(tmp_path / "q.db").comment("ENG-7", text, "run1")
    assert [m for m, _, _ in FakeJira.sent if m not in ("GET", "POST")] == []
    (_, path, body), = [s for s in FakeJira.sent if s[0] == "POST"]
    assert path.endswith("/issue/ENG-7/comment")
    code, footer = body["body"]["content"]
    assert code == {"type": "codeBlock", "content": [{"type": "text", "text": text}]}
    assert text not in str(footer)


# 2 --------------------------------------------------------------------------------------
@pytest.mark.parametrize("value", ["not_planned", "not planned", "duplicate", "completed", "reopened",
                                   "won't do", "Won't Do", "wontfix", "Done", "CLOSED", "resolved",
                                   "closed:not_planned", "done,duplicate", "status:done"])
def test_close_reasons_are_not_statuses(tmp_path, value):
    with pytest.raises(ValueError, match="status must be one of"):
        validate_changes({"status": value})
    with pytest.raises(ValueError, match="status must be one of"):
        gh_agent(tmp_path / "q.db").propose("acme/app#7", {"status": value}, "triage", ["acme/app#3"], "run1")
    assert not connect(tmp_path / "q.db").execute("SELECT COUNT(*) FROM proposals").fetchone()[0]


def test_an_approved_close_never_carries_a_close_reason(tmp_path):
    db = tmp_path / "q.db"
    pid = gh_agent(db).propose("acme/app#7", {"status": "done"}, "fixed in #8", ["acme/app#8"], "run1")["proposal_id"]
    gh_reviewer(db).approve(pid)
    (_, _, patch), = [s for s in FakeHTTP.sent if s[0] == "PATCH"]
    assert set(patch) <= {"state", "labels"} and patch["state"] == "closed"  # no state_reason from anyone


# 3 --------------------------------------------------------------------------------------
def test_a_second_due_label_added_while_a_proposal_waits_is_drift(tmp_path):
    db = tmp_path / "q.db"
    FakeHTTP.issue = dict(ghb.ISSUE, labels=[{"name": "due:2027-01-10"}])
    a = gh_agent(db)
    assert a.get("acme/app#7")["due_date"] == "2027-01-10"
    pid = a.propose("acme/app#7", {"due_date": "2027-02-01"}, "slipped", ["acme/app#9"], "run1")["proposal_id"]
    # Someone else adds a later due date. The date CommitGuard reads is still 2027-01-10.
    FakeHTTP.issue = dict(FakeHTTP.issue, labels=[{"name": "due:2027-01-10"}, {"name": "due:2027-03-01"}])
    assert a.get("acme/app#7")["due_date"] == "2027-01-10"
    with pytest.raises(ValueError, match="issue changed since this was proposed"):
        gh_reviewer(db).approve(pid)
    assert not [s for s in FakeHTTP.sent if s[0] == "PATCH"]
    assert connect(db).execute("SELECT state FROM proposals WHERE id = ?", (pid,)).fetchone()[0] == "pending"


# 4 --------------------------------------------------------------------------------------
def test_a_security_level_removed_while_a_title_waits_is_drift(tmp_path):
    db = tmp_path / "q.db"
    secured = issue()
    secured["fields"]["security"] = {"id": "10100", "name": "Incident responders"}
    FakeJira.state["issue"] = secured
    a = jira_agent(db)
    a.get("ENG-7")  # reads the issue under its security level
    res = a.propose("ENG-7", {"title": "Breach via vendor VPN, see INC-4"}, "clearer title", ["INC-4"], "run1")
    row = connect(db).execute("SELECT leak_sources FROM proposals WHERE id = ?", (res["proposal_id"],)).fetchone()
    assert row[0] is None  # same audience as what it read: no leak flag, so the drift check must catch it
    # The security level is removed: the title would now be visible to everyone in ENG.
    del FakeJira.state["issue"]["fields"]["security"]
    with pytest.raises(ValueError, match="issue changed since this was proposed"):
        jira_reviewer(db).approve(res["proposal_id"])
    assert not [s for s in FakeJira.sent if s[0] in ("PUT", "POST") and not s[1].endswith("/comment")]
    assert FakeJira.state["issue"]["fields"]["summary"] == "Flaky deploy"
