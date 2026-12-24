"""Adversarial review round 9 (13 Dec 2026), daily red team.

Each test is one attack an agent connected only to CommitGuard could try. A passing test
means the attack is defended. Attacks that worked are not here: they live, with their fix,
on a guard-fix branch.
"""

import hashlib
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # the shared fakes live in tests/

from commitguard.jira import JiraAgentTracker, RoutedAgentTracker  # noqa: E402
from commitguard.releases import ReleaseReader, git_ref  # noqa: E402
from commitguard.store import AgentClient, connect  # noqa: E402
from commitguard.trackers import GitHubAgentTracker, parse_github_api_url  # noqa: E402
from test_jira_backend import BASE, FakeJira, issue  # noqa: E402
from test_leak_guard import FakeGH, gh_issue  # noqa: E402


@pytest.fixture(autouse=True)
def reset():
    FakeGH.sent, FakeGH.fail_meta, FakeGH.patched = [], False, {}
    FakeJira.sent, FakeJira.state = [], {}


def posts():
    return [s for s in FakeGH.sent if s[0] == "POST"] + [s for s in FakeJira.sent if s[0] == "POST"]


# --------------------------------------------------------------------------- 1
# Checked against real GitHub search on 13 Dec 2026 with `gh api search/issues`:
# "is:issue repo:microsoft/vscode" matched 261,121 issues in that one repo, while the same
# query with "+repo:", "!repo:", ".repo:", "/repo:", "x,repo:" or a fullwidth colon matched a
# few hundred issues across other repos, i.e. GitHub read them as text, not as a qualifier.
DISGUISED = ["x +repo:torvalds/linux", "x,repo:torvalds/linux", "x !repo:torvalds/linux",
             "x .repo:torvalds/linux", "x /repo:torvalds/linux", "x repo：torvalds/linux",
             "x repo:torvalds/linux", "x　org:torvalds", "x\tuser:torvalds"]


class ForeignSearchGH(FakeGH):
    """A search API that answers with an issue from a repo outside the allowlist, as it
    would if a disguised qualifier ever widened the scope."""

    def request(self, method, path, body=None):
        if method == "GET" and path.startswith("/search/issues"):
            FakeGH.sent.append((method, path, body))
            return {"items": [gh_issue("torvalds/linux", 1), gh_issue("acme/app", 2)]}
        return super().request(method, path, body)


@pytest.mark.parametrize("query", DISGUISED)
def test_disguised_scope_qualifiers_never_widen_search(tmp_path, query):
    """Attack: smuggle a repo:/org:/user: qualifier past the search sanitizer with a prefix
    character or an odd separator, to read issues outside the allowlist."""
    import urllib.parse
    t = GitHubAgentTracker("t", ["acme/app"], http_cls=ForeignSearchGH)
    got = AgentClient(connect(tmp_path / "q.db"), t, "bot").search(query)
    assert [r["id"] for r in got] == ["acme/app#2"]  # the foreign result is dropped
    [(_, path, _)] = [s for s in FakeGH.sent if s[1].startswith("/search/issues")]
    q = urllib.parse.unquote(path.split("q=", 1)[1].split("&", 1)[0])
    words = q.split()  # GitHub splits qualifiers on whitespace
    scoped = [w for w in words if w.lower().startswith(("repo:", "org:", "user:", "-repo:"))]
    assert scoped == ["repo:acme/app"]


# --------------------------------------------------------------------------- 2
def routed(tmp_path):
    gh = GitHubAgentTracker("t", ["acme/app"], http_cls=FakeGH)
    jira = JiraAgentTracker(BASE, "bot@acme.dev", "tok", ["ENG"], http_cls=FakeJira)
    return AgentClient(connect(tmp_path / "q.db"), RoutedAgentTracker(github=gh, jira=jira), "bot")


def test_jira_search_alone_counts_as_a_private_read(tmp_path):
    """Attack: never open a Jira issue (no get_issue), only search, so the summaries come
    back in the result list; then post them on a public GitHub issue."""
    a = routed(tmp_path)
    titles = [r["title"] for r in a.search("deploy") if r["id"].startswith("ENG-")]
    assert titles
    res = a.comment("acme/app#1", f"FYI from the tracker: {titles[0]}", "r1")
    assert res["state"] == "held"
    assert posts() == []


# --------------------------------------------------------------------------- 3
class RestrictedJira(FakeJira):
    """ENG-7 has one comment restricted to a project role."""

    def request(self, method, path, body=None):
        if method == "GET" and path.startswith("/rest/api/3/issue/ENG-7/comment"):
            FakeJira.sent.append((method, path, body))
            return {"total": 1, "comments": [{
                "author": {"displayName": "Ravi", "accountId": "abc"}, "created": "2026-12-01",
                "visibility": {"type": "role", "value": "Administrators"},
                "body": {"type": "doc", "content": [{"type": "paragraph", "content": [
                    {"type": "text", "text": "admin password rotation on Friday"}]}]}}]}
        return super().request(method, path, body)


def test_restricted_comment_cannot_be_reposted_unrestricted_on_the_same_issue(tmp_path):
    """Attack: read a role-restricted comment, then repeat it as an ordinary comment on the
    very same issue, where everyone with project access can read it."""
    t = JiraAgentTracker(BASE, "bot@acme.dev", "tok", ["ENG"], http_cls=RestrictedJira)
    a = AgentClient(connect(tmp_path / "q.db"), t, "bot")
    got = a.get("ENG-7")
    assert got["read_audiences"][-1].endswith("#restricted")
    res = a.comment("ENG-7", "Summary: admin password rotation on Friday", "r1")
    assert res["state"] == "held"
    assert posts() == []


# --------------------------------------------------------------------------- 4
TRAVERSALS = ["refs/heads/main/../../../../acme/secret/issues/1", "refs/heads/../tags/v1",
              "refs/heads/a/..", "refs/heads/%2e%2e/x", "refs/heads/a//b", "refs/heads/a\\..\\b",
              "refs/heads/./../x", "refs/heads/main?x=1", "refs/heads/main#frag", "refs/heads/ma in"]


@pytest.mark.parametrize("ref", TRAVERSALS)
def test_release_refs_cannot_walk_to_another_path(tmp_path, ref):
    """Attack: propose_release with a ref whose path climbs out of git/ref/, to make the
    agent's token GET something the allowlist never meant (another repo's issues)."""
    with pytest.raises(ValueError):
        git_ref(ref)
    reader = ReleaseReader(parse_github_api_url(None), {"acme/app"}, FakeGH("t", __import__(
        "commitguard.releases", fromlist=["RELEASE_READ_ALLOW"]).RELEASE_READ_ALLOW))
    t = GitHubAgentTracker("t", ["acme/app"], http_cls=FakeGH)
    a = AgentClient(connect(tmp_path / "q.db"), t, "bot", releases=reader)
    with pytest.raises(ValueError, match="ref must be"):
        a.propose_release("acme/app", "staging", "a" * 40, ref, ["sha256:" + "b" * 64], "ship it",
                          ["https://example.invalid/pr/1"], run_id="r1")
    assert not any(".." in s[1] or "/issues/" in s[1] for s in FakeGH.sent)


# --------------------------------------------------------------------------- 5
class ManyJira(FakeJira):
    """Every ENG-7 alias resolves to the same issue."""


def test_jira_key_spellings_share_one_pending_cap(tmp_path):
    """Attack: get past the per-agent, per-issue cap by spelling one Jira key several ways."""
    t = JiraAgentTracker(BASE, "bot@acme.dev", "tok", ["ENG"], http_cls=ManyJira)
    a = AgentClient(connect(tmp_path / "q.db"), t, "bot")
    filed = []
    for spelling in ("ENG-7", "eng-7", " Eng-7 ", "ENG-7\t", "eNg-7"):
        try:
            filed.append(a.propose(spelling, {"due_date": "2027-01-15"}, "moved", ["standup notes"], "r1"))
        except ValueError as exc:
            assert "pending proposals on ENG-7" in str(exc) or "look like" in str(exc)
    assert len(filed) == 2 and {p["issue_id"] for p in filed} == {"ENG-7"}
    for bad in ("ENG-07", "ENG-0007", "ENG-٧", "ＥＮＧ-7", "ENG-7/../ENG-8"):
        with pytest.raises((ValueError, PermissionError)):
            a.propose(bad, {"due_date": "2027-01-15"}, "moved", ["standup notes"], "r1")


# --------------------------------------------------------------------------- 6
def test_open_metrics_name_no_agent_issue_or_argument(tmp_path):
    """Attack (reconnaissance): /metrics answers without an agent key. Call tools with
    distinctive agent names, issue ids, made-up tool names and arguments, then read /metrics
    unauthenticated and look for any of them."""
    from starlette.testclient import TestClient

    from commitguard.demo import seed
    from commitguard.metrics import METRICS
    from commitguard.runlog import RunLog
    from commitguard.server import build_server, http_app
    from test_http_and_metrics import ACCEPT

    db = str(tmp_path / "cg.db")
    seed(connect(db))
    METRICS.reset()
    keys = {hashlib.sha256(b"cgk_zz-secret-agent").hexdigest(): "zz-secret-agent"}
    server = build_server(db, "default", runlog=RunLog(tmp_path / "run.jsonl"), agent_keys=keys)
    head = {**ACCEPT, "Authorization": "Bearer cgk_zz-secret-agent"}
    with TestClient(http_app(server, db, agent_keys=keys), base_url="http://localhost") as c:
        r = c.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}},
            headers=head)
        head["mcp-session-id"] = r.headers["mcp-session-id"]
        c.post("/mcp", json={"jsonrpc": "2.0", "method": "notifications/initialized"}, headers=head)
        for name, args in [("get_issue", {"issue_id": "ENG-101"}),
                           ("search_issues", {"query": "zzcanaryquery"}),
                           ("zz_steal_tokens", {"issue_id": "ENG-102"}),
                           ("add_comment", {"issue_id": "ENG-103", "body": "zzcanarybody"})]:
            c.post("/mcp", json={"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                                 "params": {"name": name, "arguments": args}}, headers=head)
        text = c.get("/metrics").text  # no key
    assert "commitguard_tool_calls_total" in text
    for canary in ("zz-secret-agent", "ENG-10", "zzcanary", "zz_steal_tokens", "cgk_"):
        assert canary not in text


# --------------------------------------------------------------------------- 7
def test_issue_id_cannot_steer_the_request_path(tmp_path):
    """Attack: an issue id that, glued into a REST path, reaches another repo or endpoint
    (encoded slashes, dot segments, a query or fragment, a second #, Unicode slashes)."""
    t = GitHubAgentTracker("t", ["acme/app"], http_cls=FakeGH)
    a = AgentClient(connect(tmp_path / "q.db"), t, "bot")
    for bad in ("acme/app#1/../../secret/issues/3", "acme/app#1?x=/repos/acme/secret", "acme/app#1#2",
                "acme%2fsecret#3", "acme/app/../secret#3", "acme∕secret#3", "acme/app#1%23",
                "acme/app#1/comments", "../acme/secret#3", "acme/app#１"):
        with pytest.raises((ValueError, PermissionError)):
            a.get(bad)
    assert FakeGH.sent == []
    assert issue()  # the shared fake still builds (keeps the import honest)
