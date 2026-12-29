"""Red team 29 Dec 2026: get private content out past the leak guard with a link.

BROKEN before this fix. After a private read, a comment that carries a link or an email
address is held even when it goes back to the same private place, because a link is a way
out (a person or a bot could follow it). The address check meant to drop combining marks
("Drop combining and format characters"), but it dropped them after NFKC, and NFKC had
already joined most marks to the letter before them: "https" + U+0301 became "httpś",
"www" + U+0301 "ẃww", "example" + U+0301 "exámple". A precomposed letter isn't a mark, so
it stayed, the patterns didn't match, and the comment was posted, with the host, path and
query (where the private text rides) still plain ASCII. Fix: also read the decomposed form
(NFKD, entities decoded), where every mark stands alone and is dropped.
"""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # the shared helpers live in tests/

from commitguard.store import AgentClient, _has_address, connect  # noqa: E402
from commitguard.trackers import GitHubAgentTracker  # noqa: E402
from test_leak_guard import FakeGH  # noqa: E402

LINKS = ["https\u0301://evil.example/x?d=roadmap", "http\u0307://evil.example/x", "w\u0301ww.evil.example/x",
         "ww\u0301w.evil.example", "evil@exa\u0301mple.com", "evil@example.co\u0301m",
         "mailto\u0301:evil@example.com", "http&#347;://evil.example/x", "&#7811;ww.evil.example"]


@pytest.fixture(autouse=True)
def reset():
    FakeGH.sent, FakeGH.fail_meta, FakeGH.patched = [], False, {}


@pytest.mark.parametrize("link", LINKS)
def test_a_link_with_a_joined_combining_mark_is_an_address(link):
    assert _has_address(f"see {link} for details")


@pytest.mark.parametrize("link", LINKS)
def test_after_a_private_read_it_is_held_not_posted(tmp_path, link):
    a = AgentClient(connect(tmp_path / "q.db"), GitHubAgentTracker("t", ["acme/app", "acme/secret"],
                                                                  http_cls=FakeGH), "bot")
    a.get("acme/secret#3")
    res = a.comment("acme/secret#3", f"roadmap notes at {link}", "r1")
    assert res["state"] == "held"
    assert [s for s in FakeGH.sent if s[0] == "POST"] == []


@pytest.mark.parametrize("body", ["Café résumé naïve", "e\u0301 decomposed text", "version 2.0 shipped",
                                  "日本語のテキスト。終わり", "ratio 3:2 and time 10:30"])
def test_ordinary_text_is_not_an_address(body):
    assert not _has_address(body)
