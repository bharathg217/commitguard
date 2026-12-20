"""Red team 20 Dec 2026. Each test is one attack an agent connected only to CommitGuard
could try; a passing test means the attack is defended.

1. Unicode case mapping: Jira keys are upper-cased before they are checked, and some
   non-ASCII letters upper-case to ASCII ("ſ" -> "S", "ı" -> "I", "ﬀ" -> "FF"). Try to use
   that to reach a project outside the allowlist, or to put non-ASCII into a request path.
2. Stale proposal: the Jira issue is moved to another project between proposal and
   approval. Try to get the approved change applied to the moved issue.
3. Stale proposal: the issue is given a security level (made confidential) after the
   proposal. Try to get it applied anyway.
4. Change status without a human: try to get an issue proposal approved through the
   release auto-approve policy, even with every environment allowed by policy.
5. Private content somewhere more public: put private text in a proposal's rationale and
   evidence, then let a person approve the change. Try to get that text written to the issue.
"""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # the shared helpers live in tests/

from commitguard.demo import seed  # noqa: E402
from commitguard.jira import JiraAgentTracker, RoutedAgentTracker  # noqa: E402
from commitguard.review import ReviewerClient, SqliteReviewerTracker  # noqa: E402
from commitguard.store import AgentClient, connect  # noqa: E402
from commitguard.trackers import SqliteAgentTracker  # noqa: E402
from test_jira_backend import BASE, FakeJira, issue, jira_agent, reviewer  # noqa: E402


@pytest.fixture(autouse=True)
def _reset():
    FakeJira.sent = []
    FakeJira.state = {}


def _writes():
    return [s for s in FakeJira.sent if s[0] in ("PUT", "POST", "DELETE")]


# --------------------------------------------------------------------------- 1
class AnyKeyJira(FakeJira):
    """Answers any issue key with that issue, so only CommitGuard's own checks stand in the way."""

    def request(self, method, path, body=None):
        if not self._allowed(method, path.split("?", 1)[0]):
            raise PermissionError(f"blocked {method} {path}")
        FakeJira.sent.append((method, path, body))
        if method == "GET" and "/issue/" in path and "/comment" not in path:
            key = path.split("/issue/", 1)[1].split("?", 1)[0]
            return issue(key=key)
        if method == "GET" and "/comment" in path:
            return {"total": 0, "comments": []}
        if method == "GET" and path.endswith("/myself"):
            return {"accountId": "bot-1"}
        return None


@pytest.mark.parametrize("alias", ["\u017fEC-1", "\u017f\u0435c-1", "s\u0130C-1", "\ufb00-1", "\u017fec-1"])
def test_unicode_case_mapping_never_reaches_another_project(tmp_path, alias):
    """"ſEC-1".upper() is "SEC-1": the allowlist must still apply, before any request."""
    t = JiraAgentTracker(BASE, "bot@acme.dev", "tok", ["ENG"], http_cls=AnyKeyJira)
    a = AgentClient(connect(tmp_path / "q.db"), t, "bot")
    with pytest.raises((ValueError, PermissionError)):
        a.get(alias)
    with pytest.raises((ValueError, PermissionError)):
        a.propose(alias, {"status": "done"}, "done", ["e"], "r1")
    with pytest.raises((ValueError, PermissionError)):
        a.comment(alias, "hello", "r1")
    with pytest.raises((ValueError, PermissionError)):
        RoutedAgentTracker(jira=t).get(alias)
    assert FakeJira.sent == []


def test_unicode_aliases_of_an_allowed_key_only_ever_send_the_ascii_key(tmp_path):
    """Spellings that fold into an allowlisted project are one issue: ASCII path, one cap."""
    t = JiraAgentTracker(BASE, "bot@acme.dev", "tok", ["ISS"], http_cls=AnyKeyJira)
    a = AgentClient(connect(tmp_path / "q.db"), t, "bot")
    filed = []
    for spelling in ("ISS-7", "\u0131\u017f\u017f-7", "i\u017fs-7", "\u0131ss-7"):
        try:
            filed.append(a.propose(spelling, {"due_date": "2027-01-15"}, "slip", ["standup"], "r1"))
        except ValueError as exc:
            assert "pending proposals on ISS-7" in str(exc)
    assert len(filed) == 2 and {p["issue_id"] for p in filed} == {"ISS-7"}
    paths = [p for _, p, _ in FakeJira.sent]
    assert paths and all(p.isascii() for p in paths)
    assert all("/issue/ISS-7" in p for p in paths if "/issue/" in p)


# --------------------------------------------------------------------------- 2
def test_issue_moved_to_another_project_after_proposal_is_never_written(tmp_path):
    """Jira answers a moved issue's old key with the issue under its new key (no redirect)."""
    jira_agent(tmp_path).propose("ENG-7", {"status": "done", "title": "Shipped"}, "fixed", ["ENG-8"], "run1")
    FakeJira.state["issue"] = issue(key="SEC-3")  # moved into a project nobody allowlisted
    r = reviewer(tmp_path)
    pid = r.pending()[0]["id"]
    with pytest.raises(LookupError):
        r.approve(pid)
    assert _writes() == []
    assert r.pending()[0]["state"] == "pending"


# --------------------------------------------------------------------------- 3
def test_security_level_added_after_proposal_is_drift(tmp_path):
    jira_agent(tmp_path).propose("ENG-7", {"title": "Rename the flaky deploy"}, "clearer", ["e"], "run1")
    confidential = issue()
    confidential["fields"]["security"] = {"id": "10001", "name": "Legal only"}
    FakeJira.state["issue"] = confidential
    r = reviewer(tmp_path)
    with pytest.raises(ValueError, match="changed since"):
        r.approve(r.pending()[0]["id"])
    assert _writes() == []
    assert r.pending()[0]["state"] == "pending"


# --------------------------------------------------------------------------- 4
def test_release_auto_approve_policy_never_approves_an_issue_change(tmp_path, monkeypatch):
    monkeypatch.setenv("COMMITGUARD_RELEASE_AUTO_APPROVE", "dev,staging,test,qa,preview")
    conn = connect(tmp_path / "q.db")
    seed(conn)
    a = AgentClient(conn, SqliteAgentTracker(conn), "bot")
    target = a.search("", None, 1)[0]
    pid = a.propose(target["id"], {"status": "done"}, "looks done", ["PR 9"], "r1")["proposal_id"]
    r = ReviewerClient(conn, SqliteReviewerTracker(conn), "policy-bot")
    with pytest.raises(PermissionError):
        r.approve_by_policy(pid)
    row = conn.execute("SELECT state, reviewer FROM proposals WHERE id = ?", (pid,)).fetchone()
    assert row["state"] == "pending" and row["reviewer"] is None
    assert conn.execute("SELECT status FROM issues WHERE id = ?", (target["id"],)).fetchone()[0] == target["status"]


# --------------------------------------------------------------------------- 5
def test_rationale_and_evidence_never_reach_the_issue(tmp_path):
    secret = "board approved 30 percent layoffs"
    jira_agent(tmp_path).propose("ENG-7", {"status": "done", "due_date": "2027-02-01", "title": "Deploy fixed"},
                                 f"because {secret}", [f"memo: {secret}"], "run1")
    r = reviewer(tmp_path)
    r.approve(r.pending()[0]["id"])
    writes = _writes()
    assert writes, "the approved change should have been applied"
    assert all(secret not in repr(body) for _, _, body in writes)
