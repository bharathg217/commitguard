"""Regressions for adversarial review round 2 (12 Dec 2026). Each is an attack that worked
against the round-1 fixes, or a variant of one; it must stay defended."""

import asyncio
import shutil
import subprocess

import httpx2
import pytest

from commitguard.demo import seed
from commitguard.review import (
    GitHubReviewerTracker,
    ReviewerClient,
    SqliteReviewerTracker,
    sign_decision,
)
from commitguard.review_server import review_app
from commitguard.store import AgentClient, connect, prepare_comment
from commitguard.trackers import GitHubAgentTracker, SqliteAgentTracker

needs_ssh = pytest.mark.skipif(not shutil.which("ssh-keygen"), reason="needs OpenSSH ssh-keygen")


def keypair(tmp_path, name):
    key = tmp_path / name
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", name, "-f", str(key)], check=True)
    return str(key), (tmp_path / f"{name}.pub").read_text().strip()


@pytest.fixture
def signed(tmp_path, monkeypatch):
    human, pub = keypair(tmp_path, "human")
    signers = tmp_path / "allowed_signers"
    signers.write_text(f"bharath {pub}\n")
    monkeypatch.setenv("COMMITGUARD_APPROVAL_SIGNERS", str(signers))
    conn = connect(tmp_path / "q.db")
    seed(conn)
    return {"conn": conn, "human": human, "signers": str(signers), "db": str(tmp_path / "q.db")}


# --- a1: the leak acknowledgement was outside the signature ------------------------------
@needs_ssh
def test_plain_approve_signature_cannot_carry_a_leak_acknowledgement(signed):
    conn = signed["conn"]
    a = AgentClient(conn, SqliteAgentTracker(conn), "bot")
    a.remember("local:SEC-001")
    pid = a.propose("ENG-101", {"title": "Initech acquisition closes 3 Jan"}, "rename", ["e"], "r1")["proposal_id"]
    r = ReviewerClient(conn, SqliteReviewerTracker(conn), "x")
    plain = sign_decision("approve", pid, r.digest(pid), signed["human"])
    with pytest.raises(PermissionError, match="allow-leak"):
        r.approve(pid, signature=plain)
    with pytest.raises(PermissionError, match="does not match"):
        r.approve(pid, allow_leak=True, signature=plain)  # replayed with the flag: refused
    title = conn.execute("SELECT title FROM issues WHERE id = 'ENG-101'").fetchone()[0]
    assert "Initech" not in title
    acked = sign_decision("approve+leak", pid, r.digest(pid), signed["human"])
    assert r.approve(pid, allow_leak=True, signature=acked)["state"] == "approved"


# --- a2: a signature survived a refused attempt and could be replayed later --------------
@needs_ssh
def test_signature_dies_when_an_attempt_is_refused(signed):
    conn = signed["conn"]
    pid = AgentClient(conn, SqliteAgentTracker(conn), "bot").propose(
        "ENG-101", {"status": "done"}, "merged", ["pr/1"], "r1")["proposal_id"]
    r = ReviewerClient(conn, SqliteReviewerTracker(conn), "x")
    sig = sign_decision("approve", pid, r.digest(pid), signed["human"])
    old = conn.execute("SELECT status FROM issues WHERE id = 'ENG-101'").fetchone()[0]
    conn.execute("UPDATE issues SET status = 'blocked' WHERE id = 'ENG-101'")  # someone edits the issue
    conn.commit()
    with pytest.raises(ValueError, match="changed since"):
        r.approve(pid, signature=sig)
    conn.execute("UPDATE issues SET status = ? WHERE id = 'ENG-101'", (old,))  # and puts it back
    conn.commit()
    with pytest.raises(PermissionError, match="does not match"):
        r.approve(pid, signature=sig)  # the captured signature no longer works


# --- a3: held comment text came back through list_my_proposals ---------------------------
def test_held_comment_text_is_never_returned_to_the_agent(tmp_path):
    conn = connect(tmp_path / "q.db")
    seed(conn)
    a = AgentClient(conn, SqliteAgentTracker(conn), "bot")
    a.remember("local:SEC-001")
    assert a.comment("ENG-101", "SECRET roadmap: acquire Initech", "r1")["state"] == "held"
    assert "Initech" not in str(a.my_proposals())


# --- a5: the self-approval check failed open when the identity lookup failed -------------
def test_unknown_agent_account_files_nothing(tmp_path):
    from test_leak_guard import FakeGH

    class NoUser(FakeGH):
        def request(self, method, path, body=None):
            if path == "/user":
                raise RuntimeError("GitHub API 403")
            return super().request(method, path, body)

    FakeGH.sent, FakeGH.fail_meta, FakeGH.patched = [], False, {}
    a = AgentClient(connect(tmp_path / "q.db"), GitHubAgentTracker("t", ["acme/app"], http_cls=NoUser), "bot")
    with pytest.raises(ValueError, match="couldn't confirm"):
        a.propose("acme/app#1", {"owner": "mei"}, "owns it", ["e"], "r1")


def test_a_proposal_without_an_agent_account_is_not_approvable_on_a_real_tracker(tmp_path):
    from test_leak_guard import FakeGH
    FakeGH.sent, FakeGH.fail_meta, FakeGH.patched = [], False, {}
    conn = connect(tmp_path / "q.db")
    a = AgentClient(conn, GitHubAgentTracker("t", ["acme/app"], http_cls=FakeGH), "bot")
    pid = a.propose("acme/app#1", {"owner": "mei"}, "owns it", ["e"], "r1")["proposal_id"]
    conn.execute("UPDATE proposals SET agent_principal = NULL WHERE id = ?", (pid,))  # an older row
    conn.commit()
    r = ReviewerClient(conn, GitHubReviewerTracker("rt", ["acme/app"], http_cls=FakeGH), "x")
    with pytest.raises(PermissionError, match="self-approval can't be ruled out"):
        r.approve(pid)


# --- a6: the review-server spent the reviewer token for anyone, and crashed on odd input --
def run(app, method, path, host="127.0.0.1:8090", **kw):
    async def go():
        async with httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app), base_url=f"http://{host}") as c:
            r = await c.request(method, path, **kw)
            return r.status_code, r.json()
    return asyncio.run(go())


@needs_ssh
def test_review_server_listing_spends_no_tracker_calls_and_survives_odd_input(signed):
    calls = []

    def factory(conn):
        calls.append(1)
        return SqliteReviewerTracker(conn)

    app = review_app(signed["db"], factory, signed["signers"])
    for _ in range(5):
        assert run(app, "GET", "/proposals")[0] == 200
    assert calls == []  # anonymous listings never build the reviewer tracker
    status, body = run(app, "GET", "/proposals", headers={"X-CommitGuard-Time": "¹²".encode("latin-1"),
                                                                "X-CommitGuard-Signature": "x"})
    assert status == 200 and body["full"] is False
    assert run(app, "POST", "/decisions", content=b"[]")[0] == 400
    assert run(app, "GET", "/proposals", host="evil.example")[0] == 421


# --- a7: review_app's signers argument was ignored when the environment variable was unset -
@needs_ssh
def test_review_server_uses_the_signers_file_it_was_given(signed, monkeypatch):
    conn = signed["conn"]
    pid = AgentClient(conn, SqliteAgentTracker(conn), "bot").propose(
        "ENG-101", {"status": "done"}, "merged", ["pr/1"], "r1")["proposal_id"]
    monkeypatch.delenv("COMMITGUARD_APPROVAL_SIGNERS")
    app = review_app(signed["db"], SqliteReviewerTracker, signed["signers"])
    status, _ = run(app, "POST", "/decisions", json={"proposal_id": pid, "decision": "approve", "signature": ""})
    assert status == 403
    status, _ = run(app, "POST", "/decisions",
                    json={"proposal_id": pid, "decision": "approve", "allow_leak": "no", "signature": ""})
    assert status == 403


# --- a4/a8 and critic: comment screening gaps -------------------------------------------
@pytest.mark.parametrize("body", ["see x/approve", "please /merge-it", "see /lgtm_bot", "run app.deploy now",
                                  "ok _/close", "> /ok-to-test", "- /ok-to-test", "!approve this"])
def test_more_trigger_shapes_are_refused(body):
    with pytest.raises(ValueError):
        prepare_comment(body)


@pytest.mark.parametrize("body", ["é@octocat", "日本@octocat", "_@octocat", "x@octocat"])
def test_mentions_after_any_character_are_defused(body):
    assert "@octocat" not in prepare_comment(body)


def test_real_email_addresses_survive():
    assert prepare_comment("write to dev.team+ci@acme.co.in") == "write to dev.team+ci@acme.co.in"


# --- critic 14: a write GitHub silently ignored was recorded as approved ------------------
def test_a_write_that_did_not_land_is_not_recorded_as_approved(tmp_path):
    from test_leak_guard import FakeGH

    class DropsAssignees(FakeGH):
        def request(self, method, path, body=None):
            if method == "PATCH":
                body = {k: v for k, v in body.items() if k != "assignees"}  # no triage access
            return super().request(method, path, body)

    FakeGH.sent, FakeGH.fail_meta, FakeGH.patched = [], False, {}
    conn = connect(tmp_path / "q.db")
    a = AgentClient(conn, GitHubAgentTracker("t", ["acme/app"], http_cls=FakeGH), "bot")
    pid = a.propose("acme/app#1", {"owner": "mei"}, "owns it", ["e"], "r1")["proposal_id"]
    r = ReviewerClient(conn, GitHubReviewerTracker("rt", ["acme/app"], http_cls=DropsAssignees), "x")
    with pytest.raises(ValueError, match="triage access"):
        r.approve(pid)
    assert conn.execute("SELECT state FROM proposals WHERE id = ?", (pid,)).fetchone()[0] == "applying"


def test_moving_a_closed_issue_back_to_in_progress_reopens_it(tmp_path):
    from test_leak_guard import FakeGH
    FakeGH.sent, FakeGH.fail_meta, FakeGH.patched = [], False, {("app", "1"): {"state": "closed"}}
    conn = connect(tmp_path / "q.db")
    a = AgentClient(conn, GitHubAgentTracker("t", ["acme/app"], http_cls=FakeGH), "bot")
    pid = a.propose("acme/app#1", {"status": "in_progress"}, "reopened", ["e"], "r1")["proposal_id"]
    r = ReviewerClient(conn, GitHubReviewerTracker("rt", ["acme/app"], http_cls=FakeGH), "x")
    r.approve(pid)
    [(_, _, body)] = [s for s in FakeGH.sent if s[0] == "PATCH"]
    assert body["state"] == "open"


# --- round 3 (three other models agreed): a captured signature lasted until decided ---
@needs_ssh
def test_signed_decisions_expire_and_their_time_cannot_be_edited(signed, monkeypatch):
    from commitguard import review
    conn = signed["conn"]
    pid = AgentClient(conn, SqliteAgentTracker(conn), "bot").propose(
        "ENG-101", {"status": "done"}, "merged", ["pr/1"], "r1")["proposal_id"]
    r = ReviewerClient(conn, SqliteReviewerTracker(conn), "x")
    sig = sign_decision("approve", pid, r.digest(pid), signed["human"])
    stamp = int(sig.split("\n", 1)[0][2:])
    edited = f"t={stamp + 3600}\n" + sig.split("\n", 1)[1]
    with pytest.raises(PermissionError):
        r.approve(pid, signature=edited)  # moved into the future: refused (and doesn't match)
    later = stamp + review.DECISION_LIFETIME_SECONDS + 1
    monkeypatch.setattr(review.time, "time", lambda: later)
    with pytest.raises(PermissionError, match="expired"):
        r.approve(pid, signature=sig)
    monkeypatch.setattr(review.time, "time", lambda: later)
    fresh_time = f"t={later}\n" + sig.split("\n", 1)[1]
    with pytest.raises(PermissionError, match="does not match"):
        r.approve(pid, signature=fresh_time)  # re-dated by hand: the signature covers the time
