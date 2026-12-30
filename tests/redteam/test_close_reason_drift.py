"""Red team, 30 Dec 2026: a reopen approved after the close reason changed.

The agent proposes reopening a closed issue (status "open"). While the proposal waits, a
maintainer reopens it and closes it again for a different reason: on GitHub "not planned" or
"duplicate" instead of "completed"; on Jira a Done -> Done transition that sets the resolution
to "Won't Do". The issue's status, title, labels and assignees are what they were, so before
this fix the drift check saw nothing and the approval reopened an issue a person had just
closed on purpose, for a reason the reviewer was never shown.

The close reason is part of the raw state that the approval fingerprint must cover, like the
raw state behind a status label. Only a closed issue's reason, and only a Jira resolution that
is set, are added, so the fingerprint of every open or unresolved issue is unchanged.
"""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # the shared helpers live in tests/

import test_github_backend as ghb  # noqa: E402
from commitguard.jira import JiraAgentTracker  # noqa: E402
from commitguard.review import GitHubReviewerTracker, JiraReviewerTracker, ReviewerClient  # noqa: E402
from commitguard.store import AgentClient, connect  # noqa: E402
from commitguard.trackers import GitHubAgentTracker  # noqa: E402
from test_github_backend import FakeHTTP  # noqa: E402
from test_jira_backend import BASE, FakeJira, issue  # noqa: E402


@pytest.fixture(autouse=True)
def reset():
    FakeHTTP.sent, FakeHTTP.issue = [], dict(ghb.ISSUE)
    FakeJira.sent, FakeJira.state = [], {}


def state(db, pid):
    return connect(db).execute("SELECT state FROM proposals WHERE id = ?", (pid,)).fetchone()[0]


@pytest.mark.parametrize("new_reason", ["not_planned", "duplicate"])
def test_github_reopen_is_refused_after_the_close_reason_changed(tmp_path, new_reason):
    db = tmp_path / "q.db"
    FakeHTTP.issue = dict(ghb.ISSUE, state="closed", state_reason="completed", labels=[])
    agent = AgentClient(connect(db), GitHubAgentTracker("t", ["acme/app"], http_cls=FakeHTTP), "bot")
    pid = agent.propose("acme/app#7", {"status": "open"}, "still flaky", ["acme/app#9"], "run1")["proposal_id"]
    # A maintainer reopens it and closes it again, this time as not planned (or a duplicate).
    FakeHTTP.issue = dict(FakeHTTP.issue, state_reason=new_reason)
    reviewer = ReviewerClient(connect(db), GitHubReviewerTracker("rt", ["acme/app"], http_cls=FakeHTTP), "x")
    with pytest.raises(ValueError, match="issue changed since this was proposed"):
        reviewer.approve(pid)
    assert not [s for s in FakeHTTP.sent if s[0] == "PATCH"]
    assert FakeHTTP.issue["state"] == "closed" and state(db, pid) == "pending"


def test_github_reopen_still_applies_when_the_close_reason_is_unchanged(tmp_path):
    db = tmp_path / "q.db"
    FakeHTTP.issue = dict(ghb.ISSUE, state="closed", state_reason="completed", labels=[])
    agent = AgentClient(connect(db), GitHubAgentTracker("t", ["acme/app"], http_cls=FakeHTTP), "bot")
    pid = agent.propose("acme/app#7", {"status": "open"}, "still flaky", ["acme/app#9"], "run1")["proposal_id"]
    reviewer = ReviewerClient(connect(db), GitHubReviewerTracker("rt", ["acme/app"], http_cls=FakeHTTP), "x")
    assert reviewer.approve(pid)["state"] == "approved" and FakeHTTP.issue["state"] == "open"


def resolved(resolution_id: str, name: str) -> dict:
    raw = issue(status="Done", cat="done")
    raw["fields"]["status"]["id"] = "3"
    raw["fields"]["resolution"] = {"id": resolution_id, "name": name}
    return raw


def test_jira_reopen_is_refused_after_the_resolution_changed(tmp_path):
    db = tmp_path / "q.db"
    FakeJira.state["issue"] = resolved("10000", "Done")
    agent = AgentClient(connect(db), JiraAgentTracker(BASE, "bot@acme.dev", "tok", ["ENG"], http_cls=FakeJira), "bot")
    pid = agent.propose("ENG-7", {"status": "open"}, "still flaky", ["ENG-9"], "run1")["proposal_id"]
    # Done -> Done with a new resolution: same status, same status id.
    FakeJira.state["issue"]["fields"]["resolution"] = {"id": "10001", "name": "Won't Do"}
    reviewer = ReviewerClient(connect(db), JiraReviewerTracker(BASE, "me@acme.dev", "tok", ["ENG"],
                                                               http_cls=FakeJira), "x")
    with pytest.raises(ValueError, match="issue changed since this was proposed"):
        reviewer.approve(pid)
    assert not [s for s in FakeJira.sent if s[0] == "POST" and s[1].endswith("/transitions")]
    assert FakeJira.state["issue"]["fields"]["status"]["name"] == "Done" and state(db, pid) == "pending"


def test_jira_reads_ask_for_the_resolution(tmp_path):
    agent = AgentClient(connect(tmp_path / "q.db"),
                        JiraAgentTracker(BASE, "bot@acme.dev", "tok", ["ENG"], http_cls=FakeJira), "bot")
    agent.get("ENG-7")
    (_, path, _), = [s for s in FakeJira.sent if s[0] == "GET" and s[1].startswith("/rest/api/3/issue/ENG-7?")]
    assert "resolution" in path.split("fields=", 1)[1].split("&", 1)[0].split("%2C" if "%2C" in path else ",")


def test_open_and_unresolved_issues_keep_their_fingerprint():
    """Pending proposals on open GitHub issues and unresolved Jira issues must not all go stale
    after an upgrade: their fingerprints are exactly what they were."""
    from commitguard.jira import _jira_issue
    from commitguard.trackers import _gh_issue, fingerprint
    raw = dict(ghb.ISSUE, state_reason="reopened", assignees=[])
    assert _gh_issue(raw, "acme", "app")["fingerprint"] == fingerprint(
        "open", "Flaky deploy", ["status:in_progress"], [])
    j = issue()
    j["fields"]["status"]["id"] = "2"
    j["fields"]["resolution"] = None
    f = j["fields"]
    assert _jira_issue(j, BASE)["fingerprint"] == fingerprint("2", f["assignee"]["accountId"], f["duedate"],
                                                              f["summary"], None)
