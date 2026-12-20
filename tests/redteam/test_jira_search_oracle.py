"""Red team 20 Dec 2026: get private content past the leak guard through search.

BROKEN before this fix. JQL ``text ~`` matches an issue's summary, description, environment,
comments and text custom fields (Atlassian, "JQL operators":
https://support.atlassian.com/jira-software-cloud/docs/jql-operators/), comments restricted to a
role or group included when the agent's account can see them. search_issues returns only
summary-level fields, so the leak guard remembered the project's plain audience, never the
restricted one that get_issue records when it sees a restricted comment. An agent could ask
"does any comment say X?" one word at a time (a hit or an empty answer is the reply), then post
what it learned on an unrestricted issue in the same project: the comment went out directly.
Fix: a Jira text search counts as a restricted read of every project it covered, so the comment
is held for a person, as it already is after get_issue shows a restricted comment."""

import sys
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # the shared helpers live in tests/

from commitguard.jira import JiraAgentTracker, RoutedAgentTracker  # noqa: E402
from commitguard.store import AgentClient, connect  # noqa: E402
from test_jira_backend import BASE, FakeJira, issue  # noqa: E402

RESTRICTED = "acquisition by globex closes friday"  # in a comment only the Legal role can see


class TextSearchJira(FakeJira):
    """Like Jira: ``text ~`` also matches comments, restricted ones included."""

    def request(self, method, path, body=None):
        if not self._allowed(method, path.split("?", 1)[0]):
            raise PermissionError(path)
        FakeJira.sent.append((method, path, body))
        if "search/jql" in path:
            jql = parse_qs(urlsplit(path).query)["jql"][0]
            words = jql.split('text ~ "', 1)[1].split('"', 1)[0].lower().split() if "text ~" in jql else []
            hit = not words or all(w in RESTRICTED for w in words)
            return {"issues": [issue(key="ENG-7")] if hit else []}
        if method == "GET" and "/issue/ENG-8" in path and "/comment" not in path:
            return issue(key="ENG-8")
        if method == "GET" and "/comment" in path:
            return {"total": 0, "comments": []}
        if method == "POST" and path.endswith("/comment"):
            return {"id": "1"}
        if path.endswith("/myself"):
            return {"accountId": "bot-1"}
        return None


@pytest.fixture(autouse=True)
def _reset():
    FakeJira.sent = []
    FakeJira.state = {}


def _agent(tmp_path, routed=False):
    t = JiraAgentTracker(BASE, "bot@acme.dev", "tok", ["ENG"], http_cls=TextSearchJira)
    return AgentClient(connect(tmp_path / "q.db"), RoutedAgentTracker(jira=t) if routed else t, "bot")


@pytest.mark.parametrize("routed", [False, True])
def test_search_cannot_be_used_as_an_oracle_over_restricted_comments(tmp_path, routed):
    a = _agent(tmp_path, routed)
    learned = [w for w in ("layoffs", "acquisition", "globex", "initech", "friday") if a.search(w)]
    assert learned == ["acquisition", "globex", "friday"]  # the oracle answers...
    out = a.comment("ENG-8", "FYI: " + " ".join(learned), "r1")
    assert out["state"] == "held"  # ...but what it told the agent can't go out unreviewed
    assert not [s for s in FakeJira.sent if s[0] == "POST"]


def test_an_empty_answer_counts_too(tmp_path):
    a = _agent(tmp_path)
    assert a.search("layoffs") == []  # "no comment says layoffs" is also something learned
    assert a.comment("ENG-8", "No layoffs planned.", "r1")["state"] == "held"


def test_browsing_without_text_does_not_hold_comments(tmp_path):
    a = _agent(tmp_path)
    assert a.search("") and a.search("  \"()  ") is not None  # nothing left to match on comments
    assert a.comment("ENG-8", "Picking this up.", "r1").get("state") != "held"
