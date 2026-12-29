"""Red team 29 Dec 2026: trigger a bot through a comment.

BROKEN before this fix. Many repos run bots that act when a comment contains a command
anywhere (a GitHub Actions `if: contains(github.event.comment.body, '/approve')`, Prow-style
plugins, Jira automation "comment contains"), so prepare_comment refuses every default
trigger wherever it appears. It looked for them in the NFKC-folded text. NFKC *composes*: a
combining mark right after a trigger's last letter joins it ("/approve" + U+0301 becomes
"/apprové"), so the folded text no longer contained "/approve" and the comment was posted,
while the raw body the bots read still contains the exact ASCII "/approve". The same worked
for /lgtm, /close, /retest, /hold, /assign, /label and for triggers the operator adds in
COMMITGUARD_COMMENT_TRIGGERS. Fix: also look for triggers in the text with combining marks
removed (NFKD, then marks dropped), which contains every trigger the raw text does.
"""

import unicodedata

import pytest

from commitguard.store import AgentClient, connect, prepare_comment
from commitguard.trackers import SqliteAgentTracker

MARKS = ["\u0301", "\u0307", "\u0327", "\u0323", "\u0331", "\u20dd"]
TRIGGERS = ["/approve", "/lgtm", "/close", "/retest", "/hold", "/assign", "/label", "/merge", "/deploy",
            ".deploy", "/cherry-pick", "/commitguard"]


@pytest.mark.parametrize("trigger", TRIGGERS)
@pytest.mark.parametrize("mark", MARKS)
def test_a_trigger_with_a_combining_mark_after_it_is_refused(trigger, mark):
    body = f"thanks, {trigger}{mark} when ready"
    assert trigger in body  # the raw text a bot reads contains the exact trigger
    with pytest.raises(ValueError, match="bot command"):
        prepare_comment(body)


def test_an_operator_trigger_with_a_combining_mark_is_refused(monkeypatch):
    monkeypatch.setenv("COMMITGUARD_COMMENT_TRIGGERS", "!ship")
    with pytest.raises(ValueError, match="bot command"):
        prepare_comment("ok to !ship\u0301 it")


def test_nothing_reaches_the_issue(tmp_path):
    from commitguard.demo import seed
    conn = connect(tmp_path / "cg.db")
    seed(conn)
    agent = AgentClient(conn, SqliteAgentTracker(conn), "bot")
    before = conn.execute("SELECT COUNT(*) FROM comments").fetchone()[0]
    with pytest.raises(ValueError):
        agent.comment("ENG-101", "looks good /approve\u0301", "r1")
    assert conn.execute("SELECT COUNT(*) FROM comments").fetchone()[0] == before


@pytest.mark.parametrize("body", ["Café opens at 9, résumé attached", "naïve /approvals page is slow",
                                  "e\u0301 and n\u0303 written decomposed", "日本語のテキスト",
                                  "/ path explained: a/b"])
def test_ordinary_accented_text_still_posts(body):
    out = prepare_comment(body)
    assert unicodedata.normalize("NFC", out) == unicodedata.normalize("NFC", body)
