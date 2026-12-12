"""Where passkeys meet solo-account and batch approval.

Owner decisions under test:
1. A passkey decision alone never unlocks same-account approval (a software passkey can
   claim user verification); that still needs an SSH FIDO2 touch or a declared touch key.
2. Batch approval is SSH-signature-only; a passkey-only review-server refuses it rather
   than running it unproven.
3. With neither signers nor passkeys, behaviour is unchanged.
4. With both configured, every kind of decision works.
"""

import shutil

import pytest

pytest.importorskip("webauthn")
pytest.importorskip("cbor2")
pytestmark = pytest.mark.skipif(not shutil.which("ssh-keygen"), reason="needs OpenSSH ssh-keygen")

from commitguard import passkeys as pk  # noqa: E402
from commitguard.demo import seed  # noqa: E402
from commitguard.review import (  # noqa: E402
    GitHubReviewerTracker,
    ReviewerClient,
    SqliteReviewerTracker,
    VerifiedDecision,
    proposal_digest,
    sign_batch,
    sign_decision,
)
from commitguard.review_server import review_app  # noqa: E402
from commitguard.store import AgentClient, connect  # noqa: E402
from commitguard.trackers import GitHubAgentTracker, SqliteAgentTracker  # noqa: E402
from test_leak_guard import FakeGH  # noqa: E402
from test_passkeys import ORIGIN, RP_ID, Browser, SoftAuthenticator  # noqa: E402
from test_solo_and_batch import SkKey, audits, keypair, run  # noqa: E402

REPOS = ["acme/app", "acme/secret"]


def passkey_proof(conn, pid, decision="approve", human_verified=True, name="bharath"):
    row = conn.execute("SELECT * FROM proposals WHERE id = ?", (pid,)).fetchone()
    return VerifiedDecision(name, "passkey", decision, pid, proposal_digest(row), human_verified)


def enroll(app, file, name="bharath"):
    b, key = Browser(app), SoftAuthenticator()
    _, opts = b.post("/passkey/enroll/options", {"code": pk.create_enrollment(file, name)})
    status, body = b.post("/passkey/enroll", {"ticket": opts["ticket"], "credential": key.create(opts["publicKey"])})
    assert status == 200, body
    return b, key


def passkey_decide(b, key, pid, decision="approve"):
    status, opts = b.post("/passkey/decision/options", {"proposal_id": pid, "decision": decision})
    assert status == 200, opts
    return b.post("/passkey/decision", {"ticket": opts["ticket"], "credential": key.get(opts["publicKey"])})


# --------------------------------------------------------------------------- same account
@pytest.fixture
def solo(tmp_path, monkeypatch):
    """Agent and reviewer share the GitHub account agent-bot."""
    FakeGH.sent, FakeGH.fail_meta, FakeGH.patched = [], False, {}
    sk = SkKey()
    signers = tmp_path / "allowed_signers"
    signers.write_text(f"yubikey {sk.pub}\n")
    monkeypatch.delenv("COMMITGUARD_APPROVAL_SIGNERS", raising=False)
    monkeypatch.delenv("COMMITGUARD_TOUCH_KEYS", raising=False)
    db = str(tmp_path / "q.db")
    conn = connect(db)
    agent = AgentClient(conn, GitHubAgentTracker("t", REPOS, http_cls=FakeGH), "bot")
    pids = [agent.propose(f"acme/app#{n}", {"owner": "mei"}, "owns it", ["e"], "r1")["proposal_id"] for n in (1, 2)]

    def reviewer(**kw):
        return ReviewerClient(conn, GitHubReviewerTracker("t", REPOS, http_cls=FakeGH), "x", **kw)

    return {"conn": conn, "db": db, "pids": pids, "sk": sk, "signers": str(signers), "reviewer": reviewer,
            "tmp": tmp_path}


@pytest.mark.parametrize("with_signers", [False, True])
def test_a_passkey_alone_never_unlocks_same_account_approval(solo, with_signers):
    pid = solo["pids"][0]
    r = solo["reviewer"](signers=solo["signers"] if with_signers else None, require_proof=True)
    before = r.digest(pid)
    with pytest.raises(PermissionError) as err:
        r.approve(pid, proof=passkey_proof(solo["conn"], pid))
    msg = str(err.value)
    assert "same tracker account" in msg and "passkey" in msg and "software" in msg
    assert "FIDO2" in msg and "COMMITGUARD_TOUCH_KEYS" in msg
    assert r.pending()[0]["state"] == "pending" and r.digest(pid) != before  # the confirmation is retired
    assert not FakeGH.patched and not audits(solo["conn"], "approve")
    assert audits(solo["conn"], "approve_aborted")[-1]["reason"] == "self-approval"


def test_a_touch_on_one_decision_does_not_carry_over_to_a_passkey_decision(solo):
    """Same client, two decisions: a FIDO-signed same-account approval, then a passkey one.
    The earlier signer must not unlock the second."""
    p1, p2 = solo["pids"]
    r = solo["reviewer"](signers=solo["signers"], require_proof=True)
    assert r.approve(p1, signature=solo["sk"].decision("approve", p1, r.digest(p1)))["state"] == "approved"
    with pytest.raises(PermissionError, match="passkey confirmation doesn't unlock"):
        r.approve(p2, proof=passkey_proof(solo["conn"], p2))
    # The same proposal still approves with a touch: the passkey refusal changed nothing else.
    res = r.approve(p2, signature=solo["sk"].decision("approve", p2, r.digest(p2)))
    assert res["state"] == "approved" and res["human_verified"] is False
    recs = audits(solo["conn"], "approve")
    assert [x["same_account"] for x in recs] == ["fido-user-presence"] * 2
    assert all(x["human_verified"] is False for x in recs)


def test_a_passkey_can_still_reject_from_the_same_account(solo):
    pid = solo["pids"][0]
    r = solo["reviewer"](require_proof=True)
    res = r.reject(pid, "no", proof=passkey_proof(solo["conn"], pid, "reject"))
    assert res["state"] == "rejected" and res["human_verified"] is True


def test_review_server_refuses_a_same_account_passkey_approval(solo):
    file = str(solo["tmp"] / "allowed_passkeys")
    app = review_app(solo["db"], lambda conn: GitHubReviewerTracker("t", REPOS, http_cls=FakeGH), "",
                     allowed_hosts=["broker"], passkeys=pk.PasskeyAuthority(file, RP_ID, ORIGIN))
    b, key = enroll(app, file)
    pid = solo["pids"][0]
    before = solo["reviewer"]().digest(pid)
    status, body = passkey_decide(b, key, pid)
    assert status == 403 and "passkey confirmation doesn't unlock" in body["error"]
    assert solo["reviewer"]().digest(pid) != before and not FakeGH.patched


# --------------------------------------------------------------------------- batch
@pytest.fixture
def queue(tmp_path, monkeypatch):
    monkeypatch.delenv("COMMITGUARD_APPROVAL_SIGNERS", raising=False)
    monkeypatch.delenv("COMMITGUARD_TOUCH_KEYS", raising=False)
    human, human_pub = keypair(tmp_path, "human")
    signers = tmp_path / "allowed_signers"
    signers.write_text(f"bharath {human_pub}\n")
    db = str(tmp_path / "q.db")
    conn = connect(db)
    seed(conn)
    agent = AgentClient(conn, SqliteAgentTracker(conn), "bot")
    pids = [agent.propose(i, {"owner": o}, "owns it", ["e"], "r1")["proposal_id"]
            for i, o in (("ENG-101", "mei"), ("ENG-102", "sam"), ("ENG-104", "ana"), ("ENG-103", "kim"))]
    return {"conn": conn, "db": db, "pids": pids, "human": human, "signers": str(signers),
            "file": str(tmp_path / "allowed_passkeys")}


def digests(conn, pids):
    return {p: proposal_digest(conn.execute("SELECT * FROM proposals WHERE id = ?", (p,)).fetchone())
            for p in pids}


def test_a_passkey_only_client_refuses_batches_instead_of_running_them_unproven(queue):
    r = ReviewerClient(queue["conn"], SqliteReviewerTracker(queue["conn"]), "awaiting signature",
                       require_proof=True)
    items = digests(queue["conn"], queue["pids"])
    with pytest.raises(PermissionError, match="batch approval needs an SSH signature"):
        r.approve_batch(items)
    with pytest.raises(PermissionError, match="batch approval needs an SSH signature"):
        r.approve_batch(items, signature=sign_batch(items, queue["human"]))  # no signers to check it against
    assert {p["state"] for p in r.pending()} == {"pending"} and not audits(queue["conn"], "approve")


def test_a_passkey_only_review_server_refuses_batches(queue):
    app = review_app(queue["db"], SqliteReviewerTracker, "", allowed_hosts=["broker"],
                     passkeys=pk.PasskeyAuthority(queue["file"], RP_ID, ORIGIN))
    items = digests(queue["conn"], queue["pids"])
    payload = {"items": [{"proposal_id": k, "digest": v} for k, v in items.items()],
               "signature": sign_batch(items, queue["human"])}
    status, body = run(app, "POST", "/decisions/batch", json=payload)
    assert status == 403 and "batch approval needs SSH signatures" in body["error"]
    assert status == run(app, "POST", "/decisions/batch", content=b"x" * 100_000)[0]  # refused before reading
    assert not audits(queue["conn"], "approve")


def test_with_neither_configured_nothing_changes(queue):
    r = ReviewerClient(queue["conn"], SqliteReviewerTracker(queue["conn"]), "bharath")
    assert not r.require_proof
    assert r.approve(queue["pids"][0])["state"] == "approved"
    res = r.approve_batch(digests(queue["conn"], queue["pids"][1:]))
    assert res["approved"] == 3
    recs = audits(queue["conn"], "approve")
    assert [x["verified_reviewer"] for x in recs] == [False] * 4 and all("signer" not in x for x in recs)


def test_with_both_configured_every_kind_of_decision_works(queue):
    app = review_app(queue["db"], SqliteReviewerTracker, queue["signers"], allowed_hosts=["broker"],
                     passkeys=pk.PasskeyAuthority(queue["file"], RP_ID, ORIGIN))
    b, key = enroll(app, queue["file"])
    p_ssh, p_key, *p_batch = queue["pids"]
    # An SSH-signed single decision.
    sig = sign_decision("approve", p_ssh, digests(queue["conn"], [p_ssh])[p_ssh], queue["human"])
    status, body = run(app, "POST", "/decisions", json={"proposal_id": p_ssh, "decision": "approve",
                                                        "signature": sig})
    assert status == 200 and body["reviewer"] == "bharath (signed)" and body["human_verified"] is False
    # A passkey decision.
    status, body = passkey_decide(b, key, p_key)
    assert status == 200 and body["reviewer"] == "bharath (passkey)" and body["human_verified"] is True
    # A batch, SSH-signed.
    items = digests(queue["conn"], p_batch)
    status, body = run(app, "POST", "/decisions/batch", json={
        "items": [{"proposal_id": k, "digest": v} for k, v in items.items()],
        "signature": sign_batch(items, queue["human"])})
    assert status == 200 and body["approved"] == 2
    recs = {x["proposal"]: x for x in audits(queue["conn"], "approve")}
    assert recs[p_ssh]["signer"] == "bharath" and recs[p_ssh]["human_verified"] is False
    assert "signer" not in recs[p_key] and recs[p_key]["human_verified"] is True
    assert all(recs[p]["signer"] == "bharath" and recs[p]["human_verified"] is False for p in p_batch)
    state = {r[0]: r[1] for r in queue["conn"].execute("SELECT id, state FROM proposals")}
    assert all(state[p] == "approved" for p in queue["pids"])
