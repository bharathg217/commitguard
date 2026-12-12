"""Signed decisions: with COMMITGUARD_APPROVAL_SIGNERS set, approve and reject need an SSH
signature over the proposal's digest from a listed key. Used with a key that needs a human
for every signature (Secure Enclave with Touch ID, or a FIDO2 key), no process on the
machine can approve, even holding the reviewer's token."""

import shutil
import subprocess
import sys

import pytest

from commitguard.demo import seed
from commitguard.review import ReviewerClient, SqliteReviewerTracker, sign_decision
from commitguard.store import AgentClient, connect
from commitguard.trackers import SqliteAgentTracker

pytestmark = pytest.mark.skipif(not shutil.which("ssh-keygen"), reason="needs OpenSSH ssh-keygen")


def keypair(tmp_path, name):
    key = tmp_path / name
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", name, "-f", str(key)], check=True)
    return str(key), (tmp_path / f"{name}.pub").read_text().strip()


@pytest.fixture
def setup(tmp_path, monkeypatch):
    human, human_pub = keypair(tmp_path, "human")
    stranger, _ = keypair(tmp_path, "stranger")
    signers = tmp_path / "allowed_signers"
    signers.write_text(f"bharath {human_pub}\n")
    monkeypatch.setenv("COMMITGUARD_APPROVAL_SIGNERS", str(signers))
    conn = connect(tmp_path / "q.db")
    seed(conn)
    agent = AgentClient(conn, SqliteAgentTracker(conn), "bot")
    p1 = agent.propose("ENG-101", {"status": "done"}, "merged", ["pr/1"], "r1")["proposal_id"]
    p2 = agent.propose("ENG-104", {"owner": "mei"}, "owns it", ["e"], "r1")["proposal_id"]
    reviewer = ReviewerClient(conn, SqliteReviewerTracker(conn), "anyone")
    return {"conn": conn, "r": reviewer, "human": human, "stranger": stranger, "p1": p1, "p2": p2,
            "tmp": tmp_path}


def sig(s, decision, pid, key):
    return sign_decision(decision, pid, s["r"].digest(pid), key)


def test_unsigned_decisions_are_refused(setup):
    with pytest.raises(PermissionError, match="signed decision is required"):
        setup["r"].approve(setup["p1"])
    with pytest.raises(PermissionError):
        setup["r"].reject(setup["p1"], "no")
    assert {p["state"] for p in setup["r"].pending()} == {"pending"}


def test_a_listed_key_approves_and_is_recorded_as_the_reviewer(setup):
    res = setup["r"].approve(setup["p1"], signature=sig(setup, "approve", setup["p1"], setup["human"]))
    assert res["state"] == "approved" and res["reviewer"] == "bharath (signed)" and res["reviewer_verified"]


def test_a_key_not_in_the_file_is_refused(setup):
    with pytest.raises(PermissionError, match="not from a key"):
        setup["r"].approve(setup["p1"], signature=sig(setup, "approve", setup["p1"], setup["stranger"]))


def test_a_reject_signature_cannot_approve(setup):
    with pytest.raises(PermissionError, match="does not match"):
        setup["r"].approve(setup["p1"], signature=sig(setup, "reject", setup["p1"], setup["human"]))


def test_a_signature_cannot_be_moved_to_another_proposal(setup):
    s1 = sig(setup, "approve", setup["p1"], setup["human"])
    with pytest.raises(PermissionError, match="does not match"):
        setup["r"].approve(setup["p2"], signature=s1)


def test_editing_the_proposal_after_signing_invalidates_the_signature(setup):
    s1 = sig(setup, "approve", setup["p1"], setup["human"])
    # The agent (or anything with the database file) swaps in a different change.
    setup["conn"].execute("UPDATE proposals SET changes = ? WHERE id = ?", ('{"status": "closed"}', setup["p1"]))
    setup["conn"].commit()
    with pytest.raises(PermissionError, match="does not match"):
        setup["r"].approve(setup["p1"], signature=s1)


def test_garbage_signatures_are_refused(setup):
    for bad in ("", "hello", "-----BEGIN SSH SIGNATURE-----\nAAAA\n-----END SSH SIGNATURE-----", "x" * 9000):
        with pytest.raises(PermissionError):
            setup["r"].approve(setup["p1"], signature=bad)


def test_signed_reject(setup):
    res = setup["r"].reject(setup["p2"], "not theirs", signature=sig(setup, "reject", setup["p2"], setup["human"]))
    assert res["state"] == "rejected"


def test_cli_signs_and_approves(setup, monkeypatch):
    env_db = str(setup["tmp"] / "q.db")
    out = subprocess.run([sys.executable, "-m", "commitguard.cli", "--db", env_db, "approve", setup["p1"],
                          "--sign-with", setup["human"]], capture_output=True, text=True, timeout=60)
    assert out.returncode == 0, out.stderr
    assert '"reviewer": "bharath (signed)"' in out.stdout
    unsigned = subprocess.run([sys.executable, "-m", "commitguard.cli", "--db", env_db, "approve", setup["p2"]],
                              capture_output=True, text=True, timeout=60)
    assert unsigned.returncode == 1 and "refused:" in unsigned.stderr


def test_pending_shows_the_digest_to_sign(setup):
    rows = setup["r"].pending()
    assert all(len(r["digest"]) == 64 for r in rows)
