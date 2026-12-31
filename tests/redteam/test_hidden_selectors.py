"""Red team 31 Dec 2026: private content past the leak guard, hidden from the reviewer.

BROKEN before this fix. After reading a private repo, an agent's comment on a public issue is
held for a person to read and approve. Variation selectors (U+FE00-FE0F, U+E0100-E01EF, the
Mongolian U+180B-180F) render as nothing, so 16 of them are enough to hide any bytes as hex
nibbles after ordinary text ("variation selector smuggling"). The reviewer sees "Thanks, looking
into it" and approves; the public comment carries the private text, for any agent or script to
decode. The same works in a proposed title (the reviewer's --allow-leak check is defeated) and
with other invisible format characters (U+061C, U+1D173-1D17A, U+FFF9-FFFB). The guard refused
zero-width and bidi characters but not these.

Fix: agent text may not contain format characters (Unicode category Cf) or variation selectors,
except one U+FE0E/U+FE0F right after a symbol (so "⚠️" and "✔️" still work)."""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # the shared helpers live in tests/

from commitguard.store import prepare_comment, validate_changes  # noqa: E402
from test_leak_guard import gh_agent, posts, reset  # noqa: E402,F401 - reset is an autouse fixture

SECRET = "SECRET roadmap: acquire Initech"


def hide(text: str, alphabet: str) -> str:
    """Hex nibbles of text, one invisible character each."""
    return "".join(alphabet[n] for b in text.encode() for n in (b >> 4, b & 15))


VS = "".join(chr(0xFE00 + i) for i in range(16))
SUPPLEMENTARY_VS = "".join(chr(0xE0100 + i) for i in range(16))
MIXED_FORMAT = "\u061c\u180b\u180c\u180d\u180f\U0001d173\U0001d174\U0001d175\U0001d176\U0001d177\U0001d178" \
               "\U0001d179\U0001d17a\ufff9\ufffa\ufffb"
HIDDEN = [hide(SECRET, VS), hide(SECRET, SUPPLEMENTARY_VS), hide(SECRET, MIXED_FORMAT),
          "\ufe0f\ufe0f", "a\ufe0f", "x\ufe01", "\u2705\ufe0f\ufe0e"]


@pytest.mark.parametrize("payload", HIDDEN)
def test_a_held_comment_cannot_hide_text_from_the_reviewer(tmp_path, payload):
    a = gh_agent(tmp_path)
    a.get("acme/secret#3")
    with pytest.raises(ValueError):
        a.comment("acme/app#1", "Thanks, looking into it" + payload, "r1")
    assert posts() == []
    assert a.my_proposals() == []


@pytest.mark.parametrize("payload", HIDDEN)
def test_a_title_cannot_hide_text_from_the_reviewer(payload):
    with pytest.raises(ValueError):
        validate_changes({"title": "Fix login timeout" + payload})


@pytest.mark.parametrize("text", ["\u26a0\ufe0f blocked on storage", "done \u2714\ufe0f", "\u2764\ufe0f thanks",
                                  "\u2705 shipped", "caf\u00e9 \u00fcber na\u00efve", "\u65e5\u672c\u8a9e"])
def test_ordinary_emoji_and_text_still_work(text):
    assert prepare_comment(text) == text
    assert validate_changes({"title": text}) == {"title": text}
