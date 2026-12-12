"""Regressions for adversarial review round 3 (12 Dec 2026)."""

import asyncio
import shutil
import subprocess

import httpx2
import pytest

from commitguard.demo import seed
from commitguard.review import GitHubReviewerTracker, ReviewerClient, SqliteReviewerTracker, sign_decision
from commitguard.review_server import review_app
from commitguard.store import AgentClient, connect, prepare_comment
from commitguard.trackers import ApplyUncertain, GitHubAgentTracker, SqliteAgentTracker

needs_ssh = pytest.mark.skipif(not shutil.which("ssh-keygen"), reason="needs OpenSSH ssh-keygen")


@pytest.fixture
def signed(tmp_path, monkeypatch):
    key = tmp_path / "human"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "h", "-f", str(key)], check=True)
    signers = tmp_path / "allowed_signers"
    signers.write_text(f"bharath {(tmp_path / 'human.pub').read_text().strip()}\n")
    monkeypatch.setenv("COMMITGUARD_APPROVAL_SIGNERS", str(signers))
    conn = connect(tmp_path / "q.db")
    seed(conn)
    return {"conn": conn, "key": str(key), "signers": str(signers), "db": str(tmp_path / "q.db")}


def gh(tmp_path, http):
    from test_leak_guard import FakeGH
    FakeGH.sent, FakeGH.fail_meta, FakeGH.patched = [], False, {}
    conn = connect(tmp_path / "q.db")
    return conn, AgentClient(conn, GitHubAgentTracker("t", ["acme/app"], http_cls=FakeGH), "bot")


# --- f1: reconcile put the proposal back to pending with the same nonce -------------------
@needs_ssh
def test_signature_dies_when_reconcile_returns_a_proposal_to_pending(signed):
    conn = signed["conn"]
    pid = AgentClient(conn, SqliteAgentTracker(conn), "bot").propose(
        "ENG-101", {"status": "done"}, "merged", ["pr/1"], "r1")["proposal_id"]

    class Drops(SqliteReviewerTracker):
        def apply(self, issue_id, changes, reviewer):
            raise ApplyUncertain("no answer")

    r = ReviewerClient(conn, Drops(conn), "x")
    sig = sign_decision("approve", pid, r.digest(pid), signed["key"])
    with pytest.raises(ValueError, match="reconcile"):
        r.approve(pid, signature=sig)
    assert r.reconcile(pid)["state"] == "pending"
    with pytest.raises(PermissionError, match="does not match"):
        ReviewerClient(conn, SqliteReviewerTracker(conn), "x").approve(pid, signature=sig)


# --- f2: owner case differences stranded a landed write --------------------------------
def test_owner_case_does_not_strand_an_approval(tmp_path):
    from test_leak_guard import FakeGH

    class CanonicalCase(FakeGH):
        def request(self, method, path, body=None):
            out = super().request(method, path, body)
            if method == "GET" and isinstance(out, dict) and out.get("assignee"):
                out = dict(out, assignee={"login": out["assignee"]["login"].lower()})
            return out

    conn, a = gh(tmp_path, CanonicalCase)
    pid = a.propose("acme/app#1", {"owner": "Mei"}, "owns it", ["e"], "r1")["proposal_id"]
    r = ReviewerClient(conn, GitHubReviewerTracker("rt", ["acme/app"], http_cls=CanonicalCase), "x")
    assert r.approve(pid)["state"] == "approved"


# --- f3: mentions hidden in email look-alikes ---------------------------------------------
@pytest.mark.parametrize("body", ["+@octocat.-", "a.@octocat.-x", "-@octocat.-", "x%@octocat.-", "@octocat.com"])
def test_email_lookalikes_do_not_protect_a_mention(body):
    assert "@octocat" not in prepare_comment(body)


@pytest.mark.parametrize("body", ["mail dev.team+ci@acme.co.in", "a@b.io", "first.last@example.com."])
def test_real_emails_are_kept(body):
    assert prepare_comment(body) == body


# --- f4: triggers hidden inside (fake) links -----------------------------------------------
@pytest.mark.parametrize("body", ["http://approve", "thanks http://lgtm", "ok xhttp://deploy", "http://x/close"])
def test_triggers_inside_links_are_refused(body):
    with pytest.raises(ValueError):
        prepare_comment(body)


# --- f5: a title written after a private read came back to the agent ----------------------
def test_leaky_titles_are_not_echoed_to_the_agent(tmp_path):
    conn = connect(tmp_path / "q.db")
    seed(conn)
    a = AgentClient(conn, SqliteAgentTracker(conn), "bot")
    a.remember("local:SEC-001")
    a.propose("ENG-101", {"title": "Initech acquisition"}, "rename", ["e"], "r1")
    assert "Initech" not in str(a.my_proposals())


# --- f6: anonymous decisions spent the reviewer token ---------------------------------------
@needs_ssh
def test_unsigned_decisions_never_touch_the_tracker(signed):
    calls = []

    def factory(conn):
        calls.append(1)
        return SqliteReviewerTracker(conn)

    pid = AgentClient(signed["conn"], SqliteAgentTracker(signed["conn"]), "bot").propose(
        "ENG-101", {"status": "done"}, "merged", ["pr/1"], "r1")["proposal_id"]
    app = review_app(signed["db"], factory, signed["signers"])

    async def go():
        async with httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app), base_url="http://127.0.0.1") as c:
            codes = []
            for _ in range(5):
                r = await c.post("/decisions", json={"proposal_id": pid, "decision": "approve", "signature": "x"})
                codes.append(r.status_code)
            return codes

    assert asyncio.run(go()) == [403] * 5 and calls == []


# --- f7: the reviewer side failed open on its own identity lookup -----------------------
def test_reviewer_with_unknown_account_cannot_approve(tmp_path):
    from test_leak_guard import FakeGH

    class NoPrincipal(FakeGH):
        calls = 0

        def request(self, method, path, body=None):
            if path == "/user":
                NoPrincipal.calls += 1
                if NoPrincipal.calls > 1:  # identity() works, principal() doesn't
                    raise RuntimeError("GitHub API 502")
            return super().request(method, path, body)

    conn, a = gh(tmp_path, NoPrincipal)
    a.propose("acme/app#1", {"owner": "mei"}, "owns it", ["e"], "r1")
    with pytest.raises(PermissionError, match="reviewer token"):
        ReviewerClient(conn, GitHubReviewerTracker("t", ["acme/app"], http_cls=NoPrincipal), "x")


# --- f8: a reject signature claimed a row that had changed ---------------------------------
@needs_ssh
def test_reject_claims_only_the_signed_proposal(signed):
    conn = signed["conn"]
    pid = AgentClient(conn, SqliteAgentTracker(conn), "bot").propose(
        "ENG-101", {"status": "done"}, "merged", ["pr/1"], "r1")["proposal_id"]
    r = ReviewerClient(conn, SqliteReviewerTracker(conn), "x")
    sig = sign_decision("reject", pid, r.digest(pid), signed["key"])
    conn.execute("UPDATE proposals SET changes = ? WHERE id = ?", ('{"status": "closed"}', pid))
    conn.commit()
    with pytest.raises(PermissionError):
        r.reject(pid, "no", signature=sig)
    assert conn.execute("SELECT state FROM proposals WHERE id = ?", (pid,)).fetchone()[0] == "pending"
