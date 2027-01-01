"""Red team 1 Jan 2027: a Jira status the reviewer never approved.

BROKEN before this fix. To move a Jira issue, the reviewer side picks the transition whose
target status has CommitGuard's name, and otherwise any single transition into the same
status category. "Blocked" is in the same category (In Progress) as in_progress. So when the
workflow offered only "Blocked" from the issue's current status, a reviewer approving
status: in_progress moved the issue to Blocked, a status CommitGuard names and nobody
approved. The re-read then saw the wrong status and left the proposal stuck in 'applying'
with a message blaming the reviewer's access, while the issue stayed Blocked.

Fix: the category fallback never picks a status whose own name is a different CommitGuard
status (done and closed count as one, as they do everywhere else). Statuses CommitGuard has
no name for ("Resolved", "Complete") are still reached by category, as before.
"""

import json

import pytest

from commitguard.jira import JiraAgentTracker, JiraHTTP
from commitguard.review import JiraReviewerTracker, ReviewerClient
from commitguard.store import AgentClient, connect

SITE = "https://acme.atlassian.net"


class Fake(JiraHTTP):
    issue: dict = {}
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
            Fake.writes.append((method, bare, body))
        if bare.endswith("/myself"):
            return {"accountId": "bot-1" if self._email.startswith("bot") else "human-9"}
        if bare.endswith("/comment"):
            return {"total": 0, "comments": []}
        if bare.endswith("/transitions") and method == "GET":
            return {"transitions": [{"id": i, "to": {"name": n, "statusCategory": {"key": c}}}
                                    for n, i, c in Fake.transitions]}
        if bare.endswith("/transitions"):
            n, i, c = next(t for t in Fake.transitions if t[1] == body["transition"]["id"])
            Fake.issue["fields"]["status"] = {"name": n, "id": i, "statusCategory": {"key": c}}
            return None
        return json.loads(json.dumps(Fake.issue))


def _issue(status):
    return {"key": "ENG-7", "fields": {
        "summary": "Flaky deploy", "duedate": None, "assignee": None, "security": None, "description": None,
        "status": {"name": status[0], "id": status[1], "statusCategory": {"key": status[2]}},
        "project": {"key": "ENG", "projectTypeKey": "software"}}}


def _propose_and_approve(tmp_path, current, transitions, target):
    Fake.issue, Fake.transitions, Fake.writes = _issue(current), transitions, []
    db = str(tmp_path / "q.db")
    agent = AgentClient(connect(db), JiraAgentTracker(SITE, "bot@acme.dev", "t", ["ENG"], http_cls=Fake), "bot")
    pid = agent.propose("ENG-7", {"status": target}, "work started", ["PR 9"], "run1")["proposal_id"]
    reviewer = ReviewerClient(connect(db), JiraReviewerTracker(SITE, "human@acme.dev", "t", ["ENG"],
                                                               http_cls=Fake), "bharath")
    return db, pid, reviewer


TODO, REVIEW = ("To Do", "1", "new"), ("In Review", "5", "indeterminate")
BLOCKED, RESOLVED, CLOSED = ("Blocked", "41", "indeterminate"), ("Resolved", "51", "done"), ("Closed", "61", "done")


@pytest.mark.parametrize("current, transitions, target", [
    (TODO, [BLOCKED], "in_progress"),                           # Blocked is in the In Progress category
    (REVIEW, [("In Progress", "21", "indeterminate")], "blocked"),  # no category for blocked: as before
    (REVIEW, [("Open", "11", "new")], "in_progress"),
])
def test_an_approved_status_never_lands_on_another_commitguard_status(tmp_path, current, transitions, target):
    db, pid, reviewer = _propose_and_approve(tmp_path, current, transitions, target)
    with pytest.raises(ValueError, match="no single Jira transition"):
        reviewer.approve(pid)
    assert Fake.writes == []  # nothing was written: the issue keeps its status
    assert Fake.issue["fields"]["status"]["name"] == current[0]
    assert connect(db).execute("SELECT state FROM proposals WHERE id = ?", (pid,)).fetchone()[0] == "pending"


@pytest.mark.parametrize("transitions, target, lands", [
    ([RESOLVED], "done", "Resolved"),      # a status CommitGuard has no name for: still by category
    ([CLOSED], "done", "Closed"),          # done and closed are one state
    ([("Done", "31", "done")], "closed", "Done"),
    ([BLOCKED, ("In Progress", "21", "indeterminate")], "in_progress", "In Progress"),
])
def test_statuses_reached_by_name_or_an_unnamed_category_still_apply(tmp_path, transitions, target, lands):
    db, pid, reviewer = _propose_and_approve(tmp_path, TODO, transitions, target)
    assert reviewer.approve(pid)["state"] == "approved"
    assert Fake.issue["fields"]["status"]["name"] == lands
