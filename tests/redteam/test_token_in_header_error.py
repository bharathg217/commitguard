"""Red team, 17 December 2026: make a tool error print the tracker token.

Python's HTTP client refuses a header with a line break and quotes the header in its error. On
main, a GitHub token saved with a trailing newline (easy to do with a secret file) was handed to
the agent by its first tool call, and written to the run log."""

import asyncio

import pytest

from commitguard.cli import reviewer_tracker
from commitguard.jira import JiraHTTP
from commitguard.runlog import RunLog
from commitguard.server import build_server
from commitguard.trackers import GitHubHTTP

SECRET = "ghp_do_not_show_me"
BAD = [SECRET + "\n", SECRET + "\r\n", "\n" + SECRET, SECRET + "\nX-Other: 1", SECRET + " ",
       SECRET + "\u2019", SECRET + "\x00"]


@pytest.mark.parametrize("token", BAD, ids=[ascii(t) for t in BAD])
def test_a_malformed_token_is_refused_without_being_shown(token):
    with pytest.raises(ValueError, match="unexpected characters") as err:
        GitHubHTTP(token, [])
    assert SECRET not in str(err.value)


def test_a_token_with_a_trailing_newline_never_reaches_the_agent_or_the_log(tmp_path, monkeypatch):
    monkeypatch.setenv("COMMITGUARD_BACKEND", "github")
    monkeypatch.setenv("COMMITGUARD_GITHUB_REPOS", "acme/app")
    monkeypatch.setenv("COMMITGUARD_GITHUB_TOKEN", SECRET + "\n")
    monkeypatch.setenv("COMMITGUARD_REVIEWER_GITHUB_TOKEN", SECRET + "\n")
    log, said = tmp_path / "log.jsonl", []
    try:
        server = build_server(str(tmp_path / "q.db"), "bot", runlog=RunLog(log))
        asyncio.run(server.call_tool("get_issue", {"issue_id": "acme/app#1"}))
    except Exception as exc:
        said.append(str(exc))
    with pytest.raises(ValueError) as err:  # the reviewer's side prints its errors too
        reviewer_tracker(None)
    said.append(str(err.value))
    assert len(said) == 2 and SECRET not in " ".join(said)
    assert SECRET not in (log.read_text() if log.exists() else "")


def test_jira_tokens_cannot_break_the_header():
    """Cloud credentials are base64-encoded, and Data Center already refuses such a token."""
    cloud = JiraHTTP("https://acme.atlassian.net", "a@b.c", SECRET + "\n", [])
    assert cloud._auth.isprintable() and SECRET not in cloud._auth
    with pytest.raises(ValueError) as err:
        JiraHTTP("https://jira.corp.example", "", SECRET + "\n", [], flavor="datacenter")
    assert SECRET not in str(err.value)
