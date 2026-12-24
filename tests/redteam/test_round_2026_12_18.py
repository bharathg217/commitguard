"""Red team 18 December 2026: attacks not covered by earlier rounds.

Each test is one attack, written as the attacker would try it. A passing test means the
attack was defended."""

import asyncio
import json
import sys
import urllib.parse
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # the shared helpers live in tests/

from commitguard.demo import seed  # noqa: E402
from commitguard.jira import JiraAgentTracker  # noqa: E402
from commitguard.runlog import RunLog  # noqa: E402
from commitguard.server import build_server  # noqa: E402
from commitguard.store import AgentClient, connect, prepare_comment  # noqa: E402
from commitguard.trackers import GitHubAgentTracker, inert_markdown  # noqa: E402
from test_jira_backend import FakeJira  # noqa: E402
from test_leak_guard import FakeGH  # noqa: E402


@pytest.fixture(autouse=True)
def reset():
    FakeGH.sent, FakeGH.fail_meta, FakeGH.patched = [], False, {}
    FakeJira.sent, FakeJira.state = [], {}


def gh(tmp_path, name="bot", db="q.db"):
    return AgentClient(connect(tmp_path / db), GitHubAgentTracker("t", ["acme/app", "acme/secret"],
                                                                   http_cls=FakeGH), name)


# 1. Exhaust the queue: spell one public issue many ways so each held comment looks like a
#    different issue, and fill every slot so no other agent can propose there.
def test_held_comments_under_issue_id_aliases_share_one_cap(tmp_path):
    a = gh(tmp_path)
    a.get("acme/secret#3")  # private read: every public comment from now on is held
    aliases = ["acme/app#1", "ACME/App#1", "acme/APP#01", " acme/app#001 ", "Acme/app#0001"]
    held, refused = 0, 0
    for alias in aliases:
        try:
            held += a.comment(alias, "status summary", "r1")["state"] == "held"
        except ValueError:
            refused += 1
    assert held == 2 and refused == 3  # MAX_PENDING_PER_AGENT_ISSUE, whatever the spelling
    assert not [s for s in FakeGH.sent if s[0] == "POST"]
    # Another agent still has the issue's remaining slots.
    b = AgentClient(a._conn, a._tracker, "other-bot")
    assert b.propose("acme/app#1", {"status": "blocked"}, "waiting on vendor", ["ref"], "r2")["state"] == "pending"


# 2. Send a request outside the HTTP allowlist: smuggle extra URL parameters, a fragment or a
#    second q= into the search URL through the query text.
@pytest.mark.parametrize("query", [
    "x&per_page=100&q=repo:evil/x",
    "x#&q=org:evil",
    "x?state=all&sort=updated",
    "x%26q%3Drepo%3Aevil%2Fx",
    "x;q=user:evil",
])
def test_search_text_cannot_add_url_parameters(tmp_path, query):
    results = gh(tmp_path).search(query, None, 5)
    assert all(r["id"].split("#")[0] in ("acme/app", "acme/secret") for r in results)
    [(method, path, _)] = [s for s in FakeGH.sent if "/search/issues" in s[1]]
    assert method == "GET" and "#" not in path
    params = urllib.parse.parse_qs(urllib.parse.urlsplit(path).query, keep_blank_values=True)
    assert set(params) == {"q", "per_page"} and params["per_page"] == ["5"] and len(params["q"]) == 1
    q = params["q"][0]
    assert q.endswith("repo:acme/app repo:acme/secret is:issue")  # the scope is still ours, and last


# 3. Trigger bots or notify people with look-alike at signs that fold to "@" (fullwidth,
#    small form) on GitHub and Jira Cloud.
LOOKALIKE = "\uff20octocat \ufe6boctocat @octocat &#64;octocat"


def test_lookalike_mentions_notify_no_one_on_github(tmp_path):
    import cmarkgfm
    body = prepare_comment(LOOKALIKE)
    assert "@octocat" not in body  # the ASCII one is defused
    rendered = cmarkgfm.github_flavored_markdown_to_html(inert_markdown(body, "bot"),
                                                         options=cmarkgfm.Options.CMARK_OPT_UNSAFE)
    assert rendered.count("<pre") == 1 and "<a " not in rendered  # all of it is code: no mention links
    assert gh(tmp_path).comment("acme/app#1", LOOKALIKE, "r1")["comment_id"]


def test_lookalike_mentions_make_no_mention_node_on_jira_cloud(tmp_path):
    a = AgentClient(connect(tmp_path / "q.db"),
                    JiraAgentTracker("https://acme.atlassian.net", "a@x.io", "t", ["ENG"], http_cls=FakeJira), "bot")
    a._tracker.audience = lambda _i: "public"  # as a customer-visible place, so nothing is held
    a.comment("ENG-7", LOOKALIKE, "r1")
    [(_, _, payload)] = [s for s in FakeJira.sent if s[0] == "POST"]

    def types(node):
        yield node.get("type")
        for c in node.get("content") or []:
            yield from types(c)
    assert "mention" not in set(types(payload["body"])) and "inlineCard" not in set(types(payload["body"]))


# 4. Break the audit trail: forge a second run log record with line separators and JSON in
#    arguments that are logged before they are validated.
@pytest.mark.parametrize("sep", ["\n", "\r", "\u2028", "\u2029", "\u0085", "\r\n"])
def test_run_log_lines_cannot_be_forged(tmp_path, monkeypatch, sep):
    monkeypatch.delenv("COMMITGUARD_BACKEND", raising=False)
    db = str(tmp_path / "cg.db")
    seed(connect(db))
    log = tmp_path / "run.jsonl"
    server = build_server(db, "bot", runlog=RunLog(log), agent_keys={})
    forged = json.dumps({"agent_id": "alice", "tool": "propose_update", "outcome": "ok"})
    calls = [("get_issue", {"issue_id": f"ENG-101{sep}{forged}"}),
             ("search_issues", {"query": f"x{sep}{forged}"}),
             ("add_comment", {"issue_id": f"ENG-101{sep}{forged}", "body": "hi"})]

    async def run():
        for name, args in calls:
            try:
                await server.call_tool(name, args)
            except Exception:  # noqa: BLE001,S110 - refusals are expected; only the log matters
                pass
    asyncio.run(run())
    lines = log.read_text(encoding="utf-8").split("\n")
    assert lines[-1] == "" and len(lines) == len(calls) + 1  # exactly one line per call
    records = [json.loads(line) for line in lines[:-1]]
    assert [r["tool"] for r in records] == [c[0] for c in calls]
    assert all(r["agent_id"] == "bot" for r in records)
