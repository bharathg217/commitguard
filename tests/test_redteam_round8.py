"""Adversarial review round 8 (12 Dec 2026): passkeys, batch approval, solo-account mode and
the seams between them and the older guarantees.

Each test is one attack. A passing test means the attack is defended. Attacks that worked
before this round (and the fix) are marked BROKEN in their docstring."""

import asyncio
import base64
import hashlib
import os
import shutil
import threading
import time

import httpx2
import pytest

pytest.importorskip("webauthn")
pytest.importorskip("cbor2")
pytestmark = pytest.mark.skipif(not shutil.which("ssh-keygen"), reason="needs OpenSSH ssh-keygen")

from commitguard import passkeys as pk  # noqa: E402
from commitguard import review, sshsig  # noqa: E402
from commitguard.review import (  # noqa: E402
    ReviewerClient,
    SqliteReviewerTracker,
    VerifiedDecision,
    batch_message,
    proposal_digest,
    sign_batch,
    sign_bytes,
    sign_decision,
)
from commitguard.review_page import CSP, SCRIPT  # noqa: E402
from commitguard.review_server import list_message, review_app  # noqa: E402
from commitguard.store import connect  # noqa: E402
from test_leak_guard import FakeGH  # noqa: E402
from test_passkeys import ORIGIN, SoftAuthenticator, decide, enroll, options, state  # noqa: E402,F401
from test_passkeys import env as env  # noqa: E402,F401  (fixture)
from test_solo_and_batch import SkKey, _armor, _pack, audits, body, items_of, keypair, run  # noqa: E402
from test_solo_and_batch import queue as queue  # noqa: E402,F401  (fixture)
from test_solo_and_batch import solo as solo  # noqa: E402,F401  (fixture)


# --------------------------------------------------------------------------- 1
@pytest.mark.parametrize("keytype, stype", [
    ("ed25519", b"ssh-rsa"), ("ed25519", b"ecdsa-sha2-nistp256"),
    ("ecdsa", b"ssh-ed25519"), ("rsa", b"ssh-rsa"), ("rsa", b"ssh-ed25519"),
])
def test_forged_signature_with_a_mismatched_signature_type_never_starts_ssh_keygen(queue, monkeypatch,
                                                                                    keytype, stype):
    """BROKEN before round 8 (DoS, and an overclaim in BROKER.md). A forgery carrying a listed
    public key but a signature-type string that doesn't belong to it made the in-process
    check answer "can't tell" (None) instead of "forged", so it went on to three ssh-keygen
    runs. Anyone who knows the reviewer's public key (it's on github.com/<user>.keys) could
    keep the 4 signature-check slots busy. Fix: a known key type with a foreign signature
    type is refused in-process."""
    _, pub = keypair(queue["tmp"], f"victim_{keytype}", keytype)
    signers = queue["tmp"] / "signers_victim"
    signers.write_text(f"bharath {pub}\n")
    key_blob = base64.b64decode(pub.split()[1])
    sig = _pack(stype) + _pack(os.urandom(64))
    forged = _armor(b"SSHSIG" + (1).to_bytes(4, "big") + _pack(key_blob) + _pack(b"commitguard") + _pack(b"")
                    + _pack(b"sha512") + _pack(sig))
    assert sshsig.verifies(forged, "commitguard", b"anything") is False
    calls = []
    monkeypatch.setattr(review.subprocess, "run", lambda *a, **k: calls.append(a))
    with pytest.raises(PermissionError, match="does not match"):
        review.verify_decision(str(signers), "approve", "p_0123456789", "d" * 64, f"t={int(time.time())}\n{forged}")
    assert review.verify_signed(str(signers), list_message(int(time.time())), forged) is None
    assert calls == []


def test_genuine_signatures_of_every_type_still_verify_in_process(queue):
    for keytype in ("ed25519", "ecdsa", "rsa"):
        key, _ = keypair(queue["tmp"], f"good_{keytype}", keytype)
        assert sshsig.verifies(sign_bytes(b"m", key), "commitguard", b"m") is True
    k = SkKey("ecdsa")
    assert sshsig.verifies(k.sign(b"m"), "commitguard", b"m") is True


# --------------------------------------------------------------------------- 2
def test_a_replayed_batch_cannot_keep_retiring_the_reviewers_proposals(queue):
    """BROKEN before round 8 (griefing, audit noise). A batch signature is checked only against
    its own list, not the database, and every presentation gave a new nonce to each listed
    proposal still pending. Anyone who saw one batch request (it travels to the broker) could
    replay it for 15 minutes: each replay re-rotated the nonce of a proposal the reviewer had
    re-read, so their next decision on it failed as "changed", and each replay wrote another
    approve_batch audit entry in the reviewer's name. Fix: a batch with nothing still pending
    at its signed digest is refused with no side effects."""
    a, b, _ = queue["pids"]
    items = items_of(queue, [a, b])
    sig = sign_batch(items, queue["human"])
    was = queue["conn"].execute("SELECT owner FROM issues WHERE id = 'ENG-102'").fetchone()[0]
    queue["conn"].execute("UPDATE issues SET owner = 'someone-else' WHERE id = 'ENG-102'")  # b drifts
    queue["conn"].commit()
    first = queue["r"].approve_batch(items, signature=sig)
    assert first["approved"] == 1 and queue["r"].digest(b) != items[b]  # b refused and retired
    queue["conn"].execute("UPDATE issues SET owner = ? WHERE id = 'ENG-102'", (was,))  # the drift is undone
    queue["conn"].commit()
    reread = queue["r"].digest(b)  # ... and reads b again
    app = review_app(queue["db"], SqliteReviewerTracker, queue["signers"], allowed_hosts=["broker"])
    for _ in range(3):  # the attacker replays the captured batch, locally and over HTTP
        assert queue["r"].approve_batch(items, signature=sig)["approved"] == 0
        status, res = run(app, "POST", "/decisions/batch", json=body(items, sig))
        assert status == 200 and res["approved"] == 0
    assert queue["r"].digest(b) == reread  # the replays changed nothing
    assert len(audits(queue["conn"], "approve_batch")) == 1
    ok = queue["r"].approve(b, signature=sign_decision("approve", b, reread, queue["human"]))
    assert ok["state"] == "approved"


def test_a_first_presentation_still_retires_everything_it_did_not_approve(queue):
    """The fix must not weaken the old guarantee: an unapproved proposal can never be approved
    later by the same batch signature, even if it changes and changes back."""
    a, b, c = queue["pids"]
    items = items_of(queue, [a, b, c])
    sig = sign_batch(items, queue["human"])
    queue["conn"].execute("UPDATE proposals SET changes = ? WHERE id = ?", ('{"owner": "mallory"}', b))
    queue["conn"].commit()
    assert queue["r"].approve_batch(items, signature=sig)["approved"] == 2
    queue["conn"].execute("UPDATE proposals SET changes = ? WHERE id = ?", ('{"owner": "sam"}', b))
    queue["conn"].commit()
    assert queue["r"].approve_batch(items, signature=sig)["approved"] == 0
    assert queue["r"].pending()[0]["state"] == "pending"


# --------------------------------------------------------------------------- 3
def test_a_session_ends_when_its_passkey_is_revoked(env):
    """BROKEN before round 8 (low). PASSKEYS.md says "to revoke a passkey, delete its line",
    but a session it had started kept showing full proposal text (held comments, private
    titles) for up to 15 minutes. Fix: sessions remember their passkey and end with it."""
    key = enroll(env)
    other = enroll(env, "mei")
    b = env["browser"]
    _, opts = b.post("/passkey/login/options")
    assert b.post("/passkey/login", {"ticket": opts["ticket"], "credential": key.get(opts["publicKey"])})[0] == 200
    assert b.call("GET", "/proposals").json()["full"] is True
    with open(env["file"]) as f:
        lines = f.read().splitlines()
    with open(env["file"], "w") as f:  # the operator revokes bharath's passkey
        f.write("\n".join(line for line in lines if not line.startswith("bharath ")) + "\n")
    assert b.call("GET", "/proposals").json()["full"] is False
    _, opts = b.post("/passkey/login/options")
    assert b.post("/passkey/login", {"ticket": opts["ticket"], "credential": key.get(opts["publicKey"])})[0] == 403
    assert b.post("/passkey/login", {"ticket": opts["ticket"], "credential": other.get(opts["publicKey"])})[0] == 200
    assert b.call("GET", "/proposals").json()["reviewer"] == "mei"


# --------------------------------------------------------------------------- 4
@pytest.mark.parametrize("path, passkey", [("/decisions", False), ("/decisions/batch", False),
                                           ("/passkey/decision", True), ("/passkey/login", True)])
def test_deeply_nested_json_is_a_clean_refusal(env, queue, path, passkey):
    """BROKEN before round 8 (low). json.loads raises RecursionError (not a ValueError) on
    "[[[[...": it escaped every handler as an unhandled exception, a 500 with a traceback in
    the log for each 20 KB request. Fix: refused like any other malformed body."""
    nested = b"[" * 10000 + b"]" * 10000
    if passkey:
        async def go():
            async with httpx2.AsyncClient(transport=httpx2.ASGITransport(app=env["app"]), base_url=ORIGIN) as c:
                return await c.post(path, content=nested, headers={"Origin": ORIGIN,
                                                                   "Content-Type": "application/json"})
        r = asyncio.run(go())
    else:
        app = review_app(queue["db"], SqliteReviewerTracker, queue["signers"], allowed_hosts=["broker"])

        async def go():
            async with httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app), base_url="http://broker") as c:
                return await c.post(path, content=nested)
        r = asyncio.run(go())
    assert r.status_code in (400, 409) and "nested too deeply" in r.json()["error"]


# --------------------------------------------------------------------------- 5
def test_a_signer_or_passkey_with_the_agents_name_cannot_approve(queue):
    """BROKEN before round 8 (low, defence in depth). The "reviewer has the agent's name"
    refusal compared the agent's name with "bot (signed)" / "bot (passkey)", so it could
    never match a signed or passkey reviewer. Fix: the bare signer or passkey name is
    compared too."""
    a, b, _ = queue["pids"]
    key, pub = keypair(queue["tmp"], "named_bot")
    with open(queue["signers"], "a") as f:
        f.write(f"bot {pub}\n")
    r = ReviewerClient(queue["conn"], SqliteReviewerTracker(queue["conn"]), "x")
    with pytest.raises(PermissionError, match="agent's name"):
        r.approve(a, signature=sign_decision("approve", a, r.digest(a), key))
    row = queue["conn"].execute("SELECT * FROM proposals WHERE id = ?", (b,)).fetchone()
    proof = VerifiedDecision("BOT", "passkey", "approve", b, proposal_digest(row), True)
    with pytest.raises(PermissionError, match="agent's name"):
        r.approve(b, proof=proof)
    assert {p["state"] for p in r.pending()} == {"pending"}


# --------------------------------------------------------------------------- 6
def test_one_assertion_raced_from_many_threads_decides_once(env):
    """Ticket single use under concurrency: 8 threads present the same ticket and assertion."""
    key = enroll(env, key=SoftAuthenticator(counter=1))
    opts = options(env, env["p2"])
    cred = key.get(opts["publicKey"])
    row = connect(env["db"]).execute("SELECT * FROM proposals WHERE id = ?", (env["p2"],)).fetchone()
    wins, errors, go = [], [], threading.Barrier(8)

    def attempt():
        go.wait()
        try:
            wins.append(env["auth"].verify_decision(opts["ticket"], cred, proposal_digest(row)))
        except PermissionError as exc:
            errors.append(str(exc))
    threads = [threading.Thread(target=attempt) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(wins) == 1 and len(errors) == 7


def test_an_enrollment_ticket_raced_with_many_passkeys_enrolls_one(env):
    code = pk.create_enrollment(env["file"], "mei")
    status, opts = env["browser"].post("/passkey/enroll/options", {"code": code})
    assert status == 200
    creds = [SoftAuthenticator().create(opts["publicKey"]) for _ in range(6)]
    wins, go = [], threading.Barrier(6)

    def attempt(c):
        go.wait()
        try:
            wins.append(env["auth"].verify_enroll(opts["ticket"], c))
        except PermissionError:
            pass
    threads = [threading.Thread(target=attempt, args=(c,)) for c in creds]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(wins) == 1 and len(pk.PasskeyFile(env["file"]).load()) == 1


# --------------------------------------------------------------------------- 7
def test_approve_and_reject_racing_on_one_proposal_leave_one_decision(env):
    """A passkey approve and a passkey reject for the same proposal state, at once."""
    pid = env["p2"]
    row = connect(env["db"]).execute("SELECT * FROM proposals WHERE id = ?", (pid,)).fetchone()
    results, go = [], threading.Barrier(2)

    def attempt(decision):
        conn = connect(env["db"])
        r = ReviewerClient(conn, SqliteReviewerTracker(conn), "awaiting signature", require_proof=True)
        proof = VerifiedDecision("bharath", "passkey", decision, pid, proposal_digest(row), True)
        go.wait()
        try:
            results.append((r.approve if decision == "approve" else r.reject)(pid, proof=proof)["state"])
        except (ValueError, PermissionError):
            results.append("refused")
    threads = [threading.Thread(target=attempt, args=(d,)) for d in ("approve", "reject")]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sorted(results) in (["approved", "refused"], ["refused", "rejected"])
    conn = connect(env["db"])
    assert len(audits(conn, "approve")) + len(audits(conn, "reject")) == 1


# --------------------------------------------------------------------------- 8
def test_a_sign_in_assertion_cannot_confirm_a_decision(env):
    """Re-targeting: an assertion the reviewer made to sign in, presented with a decision ticket."""
    key = enroll(env)
    b = env["browser"]
    _, login = b.post("/passkey/login/options")
    signed_in = key.get(login["publicKey"])
    opts = options(env, env["p2"])
    status, res = decide(env, opts, signed_in)
    assert status == 403 and state(env, env["p2"]) == "pending"
    # and a decision assertion can't sign in
    status, _ = b.post("/passkey/login", {"ticket": login["ticket"], "credential": key.get(opts["publicKey"])})
    assert status == 403


# --------------------------------------------------------------------------- 9
def test_a_held_comment_cannot_ride_a_touched_same_account_batch(solo):
    """Seams: solo account + FIDO touch + batch + leak guard. One touch over a batch that
    includes a held comment must not post it."""
    agent = solo["agent"]
    good = solo["propose"](1)
    agent.get("acme/secret#3")
    held = agent.comment("acme/app#2", "SECRET roadmap: acquire Initech", "r1")
    assert held["state"] == "held"
    r = solo["reviewer"]()
    items = {good: r.digest(good), held["proposal_id"]: r.digest(held["proposal_id"])}
    res = r.approve_batch(items, signature=solo["sk"].batch(items))
    by = {x["proposal_id"]: x for x in res["results"]}
    assert by[good]["state"] == "approved" and by[held["proposal_id"]]["state"] == "refused"
    assert not [s for s in FakeGH.sent if s[0] == "POST"]


# --------------------------------------------------------------------------- 10
def test_sshsig_parse_confusion_is_refused(fido_signers):
    """Flags byte and framing: trailing bytes after the counter, text before the armour, a
    second armoured block, and a user-verified flag without user presence."""
    k, signers = fido_signers
    pid, digest, t = "p_0123456789", "e" * 64, int(time.time())
    msg = review.decision_message("approve", pid, digest, t)
    good = k.sign(msg)
    review.check_decision(signers, "approve", pid, digest, f"t={t}\n{good}")  # control: accepted

    f = sshsig.parse(good)
    trailing = _armor(b"SSHSIG" + (1).to_bytes(4, "big") + _pack(f["public_key"]) + _pack(f["namespace"])
                      + _pack(f["reserved"]) + _pack(f["hash_alg"]) + _pack(f["signature"] + b"\x00"))
    untouched = k.sign(msg, flags=sshsig.USER_VERIFIED)  # UV without UP
    for bad in (trailing, "junk\n" + good, untouched + good, untouched):
        with pytest.raises(PermissionError):
            review.check_decision(signers, "approve", pid, digest, f"t={t}\n{bad}")


@pytest.fixture
def fido_signers(tmp_path):
    k = SkKey()
    f = tmp_path / "allowed_signers"
    f.write_text(f"bharath {k.pub}\n")
    return k, str(f)


# --------------------------------------------------------------------------- 11
def test_one_kind_of_signed_message_never_passes_for_another(queue):
    """Cross-protocol: a signed listing, a single decision and a batch of one are distinct."""
    a = queue["pids"][0]
    r = queue["r"]
    t = int(time.time())
    listing = sign_bytes(list_message(t), queue["human"])
    with pytest.raises(PermissionError):
        r.approve(a, signature=f"t={t}\n{listing}")
    with pytest.raises(PermissionError):
        r.approve_batch({a: r.digest(a)}, signature=f"t={t}\n{listing}")
    single = sign_decision("approve", a, r.digest(a), queue["human"])
    with pytest.raises(PermissionError):
        r.approve_batch({a: r.digest(a)}, signature=single)
    one = sign_batch({a: r.digest(a)}, queue["human"])
    with pytest.raises(PermissionError):
        r.approve(a, signature=one)
    assert batch_message({a: "0" * 64}, t).startswith(b"commitguard-batch:v1:approve:")
    assert r.pending()[0]["state"] == "pending"


# --------------------------------------------------------------------------- 12
def test_agent_text_is_never_markup_on_the_review_page(env):
    """XSS: agent-written titles, rationale and comments are only ever text."""
    for sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function",
                 "setTimeout(\"", "srcdoc", "javascript:"):
        assert sink not in SCRIPT
    assert "unsafe-inline" not in CSP and "unsafe-eval" not in CSP and "script-src 'sha256-" in CSP
    conn = connect(env["db"])
    from commitguard.store import AgentClient
    from commitguard.trackers import SqliteAgentTracker
    agent = AgentClient(conn, SqliteAgentTracker(conn), "bot")
    agent.propose("ENG-102", {"owner": "sam"}, "</script><img src=x onerror=alert(1)>", ["<svg onload=x>"], "r2")
    r = env["browser"].call("GET", "/proposals")
    assert r.headers["content-type"] == "application/json" and r.headers["x-content-type-options"] == "nosniff"
    page = env["browser"].call("GET", "/review")
    assert "onerror" not in page.text and page.headers["x-frame-options"] == "DENY"


# --------------------------------------------------------------------------- 13
@pytest.mark.parametrize("headers", [
    {"Origin": "null"}, {"Origin": ORIGIN + "/"}, {"Origin": ORIGIN.upper()},
    {"Origin": "http://localhost:8091"}, {"Sec-Fetch-Site": "same-site"},
    {"Content-Type": "text/plain"}, {"Content-Type": "application/x-www-form-urlencoded"},
])
def test_csrf_variants_are_refused(env, headers):
    status, res = env["browser"].post("/passkey/decision/options", {"proposal_id": env["p2"],
                                                                     "decision": "approve"}, headers=headers)
    assert status == 403 and "review page" in res["error"]


# --------------------------------------------------------------------------- 14
def test_the_enrollment_folder_does_not_hold_usable_codes(env):
    """An agent that can list (not write) the .enroll folder sees only hashes."""
    code = pk.create_enrollment(env["file"], "bharath")
    [name] = os.listdir(pk.enroll_dir(env["file"]))
    with open(os.path.join(pk.enroll_dir(env["file"]), name)) as f:
        assert code not in f.read()
    for guess in (name[:-5], name, hashlib.sha256(name.encode()).hexdigest()):
        assert env["browser"].post("/passkey/enroll/options", {"code": guess})[0] == 403
    assert env["browser"].post("/passkey/enroll/options", {"code": code})[0] == 200


# --------------------------------------------------------------------------- 15
def test_an_expired_proposal_cannot_be_approved_with_a_passkey(env):
    """Expired but not yet marked: a challenge is still issued, the decision must fail."""
    key = enroll(env)
    conn = connect(env["db"])
    with conn:
        conn.execute("UPDATE proposals SET expires_at = '2000-01-01T00:00:00+00:00' WHERE id = ?", (env["p2"],))
    opts = options(env, env["p2"])
    status, res = decide(env, opts, key.get(opts["publicKey"]))
    assert status == 409 and state(env, env["p2"]) == "expired"
    assert audits(conn, "approve") == []


# --------------------------------------------------------------------------- 16
def test_a_batch_cannot_smuggle_a_leak_sign_off_or_exceed_the_cap(queue):
    """The dict form, duplicate ids and look-alike ids can't stretch or confuse a batch."""
    a = queue["pids"][0]
    r = queue["r"]
    d = r.digest(a)
    for bad in ({a.upper(): d}, {a + " ": d}, {a: d.upper()}, [{"proposal_id": a, "digest": d}] * 2,
                {f"p_{i:010x}": d for i in range(51)}, {a: d, "p_" + "g" * 10: d}):
        with pytest.raises(ValueError):
            r.approve_batch(bad, signature=sign_batch({a: d}, queue["human"]))
    app = review_app(queue["db"], SqliteReviewerTracker, queue["signers"], allowed_hosts=["broker"])
    status, res = run(app, "POST", "/decisions/batch",
                      json={"items": {a: d}, "signature": sign_batch({a: d}, queue["human"]), "allow_leak": True})
    assert status == 200 and res["approved"] == 1  # the dict form works; allow_leak is simply ignored
