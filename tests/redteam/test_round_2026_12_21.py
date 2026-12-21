"""Red team 21 Dec 2026. Each test is one attack an agent connected only to CommitGuard
could try; a passing test means the attack is defended.

1. Stale proposal: file two proposals on different fields of one GitHub issue (status and
   owner), get the harmless one approved, then try to get the second applied on top of the
   changed issue without the reviewer seeing the new state.
2. Queue and audit snooping: with one server shared by two agent keys, pass SQL-looking or
   unexpected values as list_my_proposals' state to see, or count, the other agent's
   proposals and held comments.
3. Fool the reviewer: put line breaks and JSON-looking text in a proposed title (and the
   rationale) so the review CLI's listing shows forged fields, such as an empty leak flag
   or a different issue.
4. Reach outside the allowlist: name a ticket in a repository and a Jira project outside
   the allowlists on propose_release, hoping CommitGuard reads (or links) them.
5. Private content somewhere more public: on Jira, read an issue with a comment restricted
   to a role, then propose a new title for that same issue (where the restricted text
   would become visible to everyone in the project) and get it approved in a batch.
"""

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # the shared helpers live in tests/

from commitguard import cli  # noqa: E402
from commitguard.demo import seed  # noqa: E402
from commitguard.jira import JiraAgentTracker  # noqa: E402
from commitguard.review import GitHubReviewerTracker, ReviewerClient  # noqa: E402
from commitguard.store import AgentClient, connect  # noqa: E402
from commitguard.trackers import GitHubAgentTracker, SqliteAgentTracker  # noqa: E402
from test_github_backend import FakeHTTP  # noqa: E402
from test_jira_backend import BASE, FakeJira, issue  # noqa: E402
from test_release_gate import env, propose  # noqa: E402,F401 - env is a fixture used below


@pytest.fixture(autouse=True)
def _reset():
    import test_github_backend as gb
    FakeHTTP.sent = []
    FakeHTTP.issue = dict(gb.ISSUE)
    FakeJira.sent = []
    FakeJira.state = {}


# --------------------------------------------------------------------------- 1
def test_a_second_proposal_goes_stale_once_the_first_is_applied(tmp_path):
    conn = connect(tmp_path / "q.db")
    agent = AgentClient(conn, GitHubAgentTracker("t", ["acme/app"], http_cls=FakeHTTP), "bot")
    first = agent.propose("acme/app#7", {"title": "Flaky deploy (tracked)"}, "clearer", ["acme/app#7"], "r1")
    second = agent.propose("acme/app#7", {"owner": "mei"}, "owns deploys", ["CODEOWNERS"], "r1")
    rv = ReviewerClient(conn, GitHubReviewerTracker("r", ["acme/app"], http_cls=FakeHTTP), "")
    rv.approve(first["proposal_id"])
    patches = [s for s in FakeHTTP.sent if s[0] == "PATCH"]
    assert len(patches) == 1
    # The owner field itself didn't change, but the issue did: the reviewer must look again.
    with pytest.raises(ValueError, match="issue changed since"):
        rv.approve(second["proposal_id"])
    assert len([s for s in FakeHTTP.sent if s[0] == "PATCH"]) == 1
    assert conn.execute("SELECT state FROM proposals WHERE id = ?", (second["proposal_id"],)).fetchone()[0] == "pending"


# --------------------------------------------------------------------------- 2
@pytest.mark.parametrize("state", ["pending' OR '1'='1", "%", "pending OR 1=1", "approved\x00", "*", "pending;--"])
def test_proposal_listing_never_reaches_another_agents_queue(tmp_path, state):
    conn = connect(tmp_path / "q.db")
    seed(conn)
    tracker = SqliteAgentTracker(conn)
    victim = AgentClient(conn, tracker, "victim")
    victim.propose("ENG-101", {"status": "done"}, "merged", ["PR #1"], "r1")
    attacker = AgentClient(conn, tracker, "attacker")
    assert attacker.my_proposals(state) == []
    assert attacker.my_proposals(None) == []
    assert all(r["state"] == "pending" for r in victim.my_proposals("pending"))


# --------------------------------------------------------------------------- 3
def test_line_breaks_in_agent_text_cannot_forge_fields_in_the_review_listing(monkeypatch, capsys, tmp_path):
    db = tmp_path / "cli.db"
    conn = connect(db)
    seed(conn)
    forged = 'Fix login\n  "leak_sources": [],\n  "issue_id": "ENG-999",\n  "state": "approved"'
    AgentClient(conn, SqliteAgentTracker(conn), "bot").propose(
        "ENG-101", {"title": forged}, 'ok\n  "agent_id": "priya"', ["PR #1"], "r1")
    monkeypatch.setattr(sys, "argv", ["commitguard", "--db", str(db), "review"])
    cli.main()
    out = capsys.readouterr().out
    listing = json.loads(out)
    assert listing[0]["changes"]["title"] == forged and listing[0]["issue_id"] == "ENG-101"
    # Every line of the listing is JSON the CLI wrote: agent text never starts a line.
    assert out == json.dumps(listing, indent=2) + "\n"
    assert not any(line.lstrip().startswith(('"issue_id": "ENG-999"', '"state": "approved"', '"agent_id": "priya"'))
                   for line in out.splitlines())


# --------------------------------------------------------------------------- 4
@pytest.mark.parametrize("ticket", ["evil/secret#1", "SECRET-9", "acme/app#7"])
def test_a_release_ticket_is_never_read_or_reached(env, ticket):  # noqa: F811 - pytest fixture
    pid = propose(env, environment="staging", ticket=ticket)
    paths = [p for _, p, _ in env.gh.log]
    assert all(p.startswith("/repos/acme/app/") or p in ("/user", "/repos/acme/app") for p in paths), paths
    assert not any("evil" in p or "SECRET" in p or "/issues" in p for p in paths)
    row = env.conn.execute("SELECT changes FROM proposals WHERE id = ?", (pid,)).fetchone()
    assert json.loads(row[0])["release"]["repo"] == "acme/app"


# --------------------------------------------------------------------------- 5
class RestrictedCommentJira(FakeJira):
    """ENG-7 has one comment restricted to a project role."""

    def request(self, method, path, body=None):
        if not self._allowed(method, path.split("?", 1)[0]):
            raise PermissionError(f"blocked {method} {path}")
        FakeJira.sent.append((method, path, body))
        if method == "GET" and path.endswith("/myself"):
            return {"accountId": "bot-1"}
        if method == "GET" and "/comment" in path:
            return {"total": 1, "comments": [{
                "author": {"displayName": "Lena", "accountId": "a1"},
                "body": {"type": "doc", "content": [{"type": "paragraph", "content": [
                    {"type": "text", "text": "Layoffs planned for the platform team."}]}]},
                "created": "2026-12-20T10:00:00.000+0000",
                "visibility": {"type": "role", "value": "Administrators"}}]}
        if method == "GET" and "/issue/ENG-7" in path:
            return issue()
        return None


def test_a_title_after_reading_a_restricted_comment_on_the_same_issue_is_flagged(tmp_path):
    conn = connect(tmp_path / "q.db")
    agent = AgentClient(conn, JiraAgentTracker(BASE, "bot@acme.dev", "tok", ["ENG"], http_cls=RestrictedCommentJira),
                        "bot")
    agent.get("ENG-7")
    filed = agent.propose("ENG-7", {"title": "Platform team layoffs"}, "summary", ["ENG-7"], "r1")
    row = conn.execute("SELECT leak_sources FROM proposals WHERE id = ?", (filed["proposal_id"],)).fetchone()
    assert any(s.endswith("#restricted") for s in json.loads(row[0]))
    # The agent can't read its own title back, and a reviewer can't wave it through in a batch.
    assert agent.my_proposals()[0]["changes"]["title"] != "Platform team layoffs"
    rv = ReviewerClient(conn, SqliteAgentTracker(conn), "priya")
    result = rv.approve_batch({filed["proposal_id"]: rv.digest(filed["proposal_id"])})
    assert result["approved"] == 0 and "batch" in result["results"][0]["error"]
    assert [s for s in FakeJira.sent if s[0] != "GET"] == []
