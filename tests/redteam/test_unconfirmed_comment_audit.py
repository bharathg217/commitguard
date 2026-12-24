"""Red team 16 Dec 2026: break the audit trail with a comment whose answer never arrives.

BROKEN before this fix. The audit entry for an agent's comment was written only after the
tracker confirmed it. When the POST landed but the answer was a timeout, a 5xx or an
unreadable body, the comment was visible on the issue and the audit log had no trace of it:
not the text, the issue or the agent. (The reviewer side already records apply_uncertain.)
Fix: such a comment is audited as comment_unconfirmed, with its text, and the error is
still raised."""

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # the shared helpers live in tests/

from commitguard.store import AgentClient, connect  # noqa: E402
from commitguard.trackers import ApplyUncertain, GitHubAgentTracker  # noqa: E402
from test_leak_guard import FakeGH  # noqa: E402


class LandsThenFails(FakeGH):
    """The comment reaches GitHub; what comes back is not a confirmation."""

    landed: list = []
    failure: object = None

    def request(self, method, path, body=None):
        res = super().request(method, path, body)
        if method == "POST":
            LandsThenFails.landed.append(body["body"])
            if isinstance(LandsThenFails.failure, Exception):
                raise LandsThenFails.failure
            return LandsThenFails.failure
        return res


def _agent(tmp_path):
    FakeGH.sent, FakeGH.fail_meta, FakeGH.patched = [], False, {}
    LandsThenFails.landed = []
    tracker = GitHubAgentTracker("t", ["acme/app"], http_cls=LandsThenFails)
    return AgentClient(connect(tmp_path / "q.db"), tracker, "bot")


def _audit(agent):
    return [(r["actor"], r["action"], json.loads(r["detail"]))
            for r in agent._conn.execute("SELECT * FROM audit ORDER BY id")]


@pytest.mark.parametrize("failure", [
    ApplyUncertain("no answer from GitHub; the write may have landed"),
    json.JSONDecodeError("Expecting value", "<html>proxy page ghp_not_a_real_token", 0),
    {},  # a 2xx answer with no comment id
], ids=["timeout-or-5xx", "unreadable-answer", "no-id"])
def test_a_comment_that_may_have_landed_is_in_the_audit_log(tmp_path, failure):
    agent = _agent(tmp_path)
    LandsThenFails.failure = failure
    with pytest.raises((RuntimeError, ValueError)):
        agent.comment("acme/app#1", "deploy notes for the weekend", "run-7")
    assert len(LandsThenFails.landed) == 1  # it is on the issue
    [(actor, action, detail)] = _audit(agent)
    assert (actor, action) == ("agent:bot", "comment_unconfirmed")
    assert detail["issue"] == "acme/app#1" and detail["run"] == "run-7"
    assert detail["body"] == "deploy notes for the weekend"
    assert "ghp_" not in json.dumps(detail)  # error text from outside is never copied in


def test_a_confirmed_comment_is_still_one_ordinary_entry(tmp_path):
    agent = _agent(tmp_path)
    LandsThenFails.failure = {"id": 77, "html_url": "https://github.com/x#c77"}
    agent.comment("acme/app#1", "hello", "run-7")
    [(_, action, detail)] = _audit(agent)
    assert action == "comment" and detail["comment_id"] == "77"
