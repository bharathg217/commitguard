"""Red team 25 Dec 2026: get private content out past the leak guard with a link that has
no scheme.

BROKEN before this fix. After a private read, a comment back into the same private place is
posted only if it carries no address (a link is a way out, even from inside that place).
"www.evil.example/x" was held, but "evil.example/c?d=<private text>" was posted: a host name
with no scheme and no "www." was not counted as an address. A person, a bot or another agent
reading the comment can follow it, and the private text goes with it in the path or query.
Fix: a host name followed by a path, a port or a query counts as an address, like "www.".
A file name ("store.py", "store.py:233", "README.md?") alone still does not.
"""

import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # the shared helpers live in tests/

from commitguard.store import AgentClient, _has_address, connect  # noqa: E402
from commitguard.trackers import GitHubAgentTracker  # noqa: E402
from test_leak_guard import FakeGH  # noqa: E402


@pytest.fixture(autouse=True)
def _reset():
    FakeGH.sent, FakeGH.fail_meta, FakeGH.patched = [], False, {}


def _agent(tmp_path):
    return AgentClient(connect(tmp_path / "q.db"),
                       GitHubAgentTracker("t", ["acme/app", "acme/secret"], http_cls=FakeGH), "bot")


@pytest.mark.parametrize("body", [
    "Mirror: evil.example/c?d=acquire-Initech",
    "see attacker.net/x",
    "evil.example:8443/collect",
    "(evil.example/a)",
    "EVIL.EXAMPLE/A",
    "sub.domain.evil.example/p",
    "evil.example?d=acquire-Initech",
    "evil。example/x",          # ideographic full stop
    "ｅｖｉｌ．ｅｘａｍｐｌｅ/x",  # fullwidth letters and dot
])
def test_a_schemeless_link_after_a_private_read_is_held(tmp_path, body):
    agent = _agent(tmp_path)
    agent.get("acme/secret#3")
    assert agent.comment("acme/secret#4", body, "r1")["state"] == "held"
    assert [s for s in FakeGH.sent if s[0] == "POST"] == []


@pytest.mark.parametrize("body", [
    "Fixed in src/app/store.py",
    "see store.py:233 and README.md?",
    "version 1.2.3 is out, e.g. today",
    "Run make check, then pytest -q tests/redteam/",
    "a/b.c d.e",
])
def test_file_names_and_versions_are_not_addresses(tmp_path, body):
    assert not _has_address(body)
    agent = _agent(tmp_path)
    agent.get("acme/secret#3")
    assert "state" not in agent.comment("acme/secret#4", body, "r1")  # posted, not held


def test_schemeless_link_screening_stays_linear_time():
    for body in ("a." * 1999 + "/", "a-" * 1999 + ".b/", ("a" * 62 + ".") * 60 + "1/", "a" * 3999 + "/"):
        start = time.perf_counter()
        _has_address(body)
        assert time.perf_counter() - start < 0.05
