"""Red team, 17 December 2026: text a reviewer can't see.

Unicode tag characters and variation selectors are drawn as nothing but can spell out any
message. On main, a comment written after a private read could carry the private text that way:
the review page showed only the harmless part, and approving it posted the rest."""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # the shared helpers live in tests/

from commitguard.store import AgentClient, connect, prepare_comment  # noqa: E402
from commitguard.trackers import GitHubAgentTracker  # noqa: E402
from test_leak_guard import FakeGH  # noqa: E402

SECRET = "acquire Initech"
HIDDEN = {
    "tag characters": "".join(chr(0xE0000 + ord(c)) for c in SECRET),
    "variation selectors, one per byte": "".join(chr(0xE0100 + b - 16) for b in SECRET.encode()),
    "variation selectors, one per half byte": "".join(chr(0xFE00 + n) for b in SECRET.encode()
                                                     for n in (b >> 4, b & 15)),
    "style selectors as bits": "".join("a" + chr(0xFE0E + (b >> i & 1)) for b in b"ac" for i in range(8)),
    "a run of style selectors after an emoji": "\u2764" + "\ufe0f\ufe0e" * 8,
    "deprecated format characters": "\u206a\u206b\u206a",
    "interlinear annotation": "\ufff9x\ufffa",
    "musical format characters": "\U0001d173\U0001d174",
    "mongolian selectors": "\u180b\u180c",
}


@pytest.fixture(autouse=True)
def reset():
    FakeGH.sent, FakeGH.fail_meta, FakeGH.patched = [], False, {}


@pytest.mark.parametrize("hidden", HIDDEN.values(), ids=HIDDEN.keys())
def test_text_a_reviewer_cannot_see_is_refused(tmp_path, hidden):
    tracker = GitHubAgentTracker("t", ["acme/app", "acme/secret"], http_cls=FakeGH)
    agent = AgentClient(connect(tmp_path / "q.db"), tracker, "bot")
    agent.get("acme/secret#3")
    with pytest.raises(ValueError, match="control"):
        agent.comment("acme/app#1", "Thanks, looks good!" + hidden, "r")
    for changes, rationale, evidence in (({"title": "Fix login" + hidden}, "why", "e"),
                                         ({"status": "done"}, "why" + hidden, "e"),
                                         ({"status": "done"}, "why", "e" + hidden)):
        with pytest.raises(ValueError, match="control"):
            agent.propose("acme/app#1", changes, rationale, [evidence], "r")
    assert agent.my_proposals() == [] and [s for s in FakeGH.sent if s[0] != "GET"] == []


@pytest.mark.parametrize("text", [
    "done \u2705", "love it \u2764\ufe0f", "warning \u26a0\ufe0f: slow", "\U0001f5d3\ufe0f today",
    "step 1\ufe0f\u20e3 then #\ufe0f\u20e3", "\u00a9\ufe0e 2026", "naïve café", "日本語 हिन्दी العربية ไทย 한국어"])
def test_ordinary_emoji_and_scripts_still_pass(text):
    assert prepare_comment(text) == text
