"""Passkey (WebAuthn) decisions on the review-server, with a software authenticator built from
`cryptography` so every flag, counter, origin and RP ID can be forged in tests.

Attacks covered: replayed assertions, a challenge for proposal A used on B, a tampered or
foreign ticket, stale challenges, a proposal edited after the challenge, wrong origin or RP ID,
missing user verification or presence, counter regression, enrollment-code reuse and expiry,
CSRF (missing or foreign Origin, form posts, cross-site fetch) and session cookie safety."""

import asyncio
import base64
import hashlib
import json
import os
import re
import time

import httpx2
import pytest

webauthn = pytest.importorskip("webauthn")
cbor2 = pytest.importorskip("cbor2")

from cryptography.hazmat.primitives import hashes  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402

from commitguard import passkeys as pk  # noqa: E402
from commitguard.demo import seed  # noqa: E402
from commitguard.review import (  # noqa: E402
    ReviewerClient,
    SqliteReviewerTracker,
    VerifiedDecision,
    proposal_digest,
)
from commitguard.review_page import CSP, SCRIPT, STYLE  # noqa: E402
from commitguard.review_server import MAX_BODY, review_app  # noqa: E402
from commitguard.store import AgentClient, connect  # noqa: E402
from commitguard.trackers import SqliteAgentTracker  # noqa: E402

ORIGIN = "http://localhost:8090"
RP_ID = "localhost"


def b64u(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


class SoftAuthenticator:
    """A passkey in software: ES256, with every field the server checks under test control."""

    def __init__(self, counter=None):
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.cred_id = os.urandom(16)
        self.counter = counter  # None: a synced passkey that always reports 0

    def cose(self):
        n = self.key.public_key().public_numbers()
        return cbor2.dumps({1: 2, 3: -7, -1: 1, -2: n.x.to_bytes(32, "big"), -3: n.y.to_bytes(32, "big")})

    @staticmethod
    def _flags(up, uv, attested=False):
        return bytes([(1 if up else 0) | (4 if uv else 0) | (0x40 if attested else 0)])

    def create(self, options, origin=ORIGIN, rp_id=None, uv=True, up=True):
        cdj = json.dumps({"type": "webauthn.create", "challenge": options["challenge"], "origin": origin}).encode()
        rp = hashlib.sha256((rp_id or options["rp"]["id"]).encode()).digest()
        count = (self.counter or 0).to_bytes(4, "big")
        auth = rp + self._flags(up, uv, True) + count + b"\0" * 16 + len(self.cred_id).to_bytes(2, "big") \
            + self.cred_id + self.cose()
        att = cbor2.dumps({"fmt": "none", "attStmt": {}, "authData": auth})
        return {"id": b64u(self.cred_id), "rawId": b64u(self.cred_id), "type": "public-key",
                "response": {"clientDataJSON": b64u(cdj), "attestationObject": b64u(att)},
                "clientExtensionResults": {}}

    def get(self, options, origin=ORIGIN, rp_id=RP_ID, uv=True, up=True, counter=None, challenge=None):
        if counter is not None:
            count = counter
        elif self.counter is not None:
            self.counter += 1
            count = self.counter
        else:
            count = 0
        cdj = json.dumps({"type": "webauthn.get", "challenge": challenge or options["challenge"],
                          "origin": origin}).encode()
        auth = hashlib.sha256(rp_id.encode()).digest() + self._flags(up, uv) + count.to_bytes(4, "big")
        sig = self.key.sign(auth + hashlib.sha256(cdj).digest(), ec.ECDSA(hashes.SHA256()))
        return {"id": b64u(self.cred_id), "rawId": b64u(self.cred_id), "type": "public-key",
                "response": {"clientDataJSON": b64u(cdj), "authenticatorData": b64u(auth),
                             "signature": b64u(sig), "userHandle": None},
                "clientExtensionResults": {}}


class Browser:
    """A same-origin page: JSON posts with the right Origin, cookies kept between calls."""

    def __init__(self, app, origin=ORIGIN):
        self.app, self.origin, self.cookies, self.view = app, origin, {}, None

    def call(self, method, path, body=None, headers=None):
        async def go():
            async with httpx2.AsyncClient(transport=httpx2.ASGITransport(app=self.app), base_url=ORIGIN) as c:
                h = {"Origin": self.origin, "Content-Type": "application/json"}
                if self.cookies:
                    h["Cookie"] = "; ".join(f"{k}={v}" for k, v in self.cookies.items())
                if self.view:
                    h["X-CommitGuard-View"] = self.view
                h.update(headers or {})
                content = json.dumps(body or {}).encode() if method == "POST" else None
                r = await c.request(method, path, content=content, headers=h)
                for raw in r.headers.get_list("set-cookie"):
                    name, _, rest = raw.partition("=")
                    value = rest.split(";", 1)[0]
                    if "Max-Age=0" in raw:
                        self.cookies.pop(name, None)
                    else:
                        self.cookies[name] = value
                if path == "/passkey/login" and r.status_code == 200:
                    self.view = r.json()["view"]
                return r
        return asyncio.run(go())

    def post(self, path, body=None, **kw):
        r = self.call("POST", path, body, **kw)
        return r.status_code, r.json()


@pytest.fixture
def env(tmp_path):
    db = str(tmp_path / "q.db")
    conn = connect(db)
    seed(conn)
    agent = AgentClient(conn, SqliteAgentTracker(conn), "bot")
    p1 = agent.propose("ENG-101", {"title": "Secret: acquiring Initech"}, "rename", ["e"], "r1")["proposal_id"]
    p2 = agent.propose("ENG-104", {"owner": "mei"}, "owns it", ["e"], "r1")["proposal_id"]
    passkeys = str(tmp_path / "allowed_passkeys")
    auth = pk.PasskeyAuthority(passkeys, RP_ID, ORIGIN)
    app = review_app(db, SqliteReviewerTracker, "", allowed_hosts=["broker"], passkeys=auth)
    return {"app": app, "auth": auth, "db": db, "conn": conn, "p1": p1, "p2": p2, "file": passkeys,
            "browser": Browser(app)}


def enroll(env, name="bharath", key=None):
    key = key or SoftAuthenticator()
    code = pk.create_enrollment(env["file"], name)
    b = env["browser"]
    status, opts = b.post("/passkey/enroll/options", {"code": code})
    assert status == 200, opts
    status, body = b.post("/passkey/enroll", {"ticket": opts["ticket"], "credential": key.create(opts["publicKey"])})
    assert status == 200, body
    return key


def options(env, pid, decision="approve", browser=None):
    status, opts = (browser or env["browser"]).post("/passkey/decision/options",
                                                    {"proposal_id": pid, "decision": decision})
    assert status == 200, opts
    return opts


def decide(env, opts, credential, reason="", browser=None):
    return (browser or env["browser"]).post("/passkey/decision",
                                            {"ticket": opts["ticket"], "credential": credential, "reason": reason})


def state(env, pid):
    return connect(env["db"]).execute("SELECT state FROM proposals WHERE id = ?", (pid,)).fetchone()[0]


# --------------------------------------------------------------------------- configuration
@pytest.mark.parametrize("rp_id, origin", [
    ("", ORIGIN), ("localhost", ""),                                 # missing
    ("example.com", "http://example.com"),                           # plain http beyond localhost
    ("example.com", "https://evil.com"),                             # RP ID not the origin's domain
    ("ample.com", "https://example.com"),                            # suffix without a dot boundary
    ("127.0.0.1", "http://127.0.0.1:8090"),                          # IP addresses can't be RP IDs
    ("example.com", "https://example.com/review"),                   # a path isn't an origin
])
def test_refuses_to_start_without_a_sound_rp_id_and_origin(tmp_path, rp_id, origin):
    with pytest.raises(SystemExit):
        pk.PasskeyAuthority(str(tmp_path / "f"), rp_id, origin)


def test_good_configurations(tmp_path):
    a = pk.PasskeyAuthority(str(tmp_path / "f"), "example.com", "https://review.example.com/")
    assert a.origin == "https://review.example.com" and a.secure
    assert not pk.PasskeyAuthority(str(tmp_path / "f"), "localhost", ORIGIN).secure
    with pytest.raises(SystemExit):
        pk.PasskeyAuthority("", "localhost", ORIGIN)


def test_from_env_and_missing_extra(tmp_path, monkeypatch):
    monkeypatch.setenv("COMMITGUARD_PASSKEYS", str(tmp_path / "f"))
    monkeypatch.setenv("REVIEW_RP_ID", RP_ID)
    monkeypatch.setenv("REVIEW_ORIGIN", ORIGIN)
    assert pk.PasskeyAuthority.from_env().rp_id == RP_ID
    monkeypatch.delenv("REVIEW_ORIGIN")
    with pytest.raises(SystemExit, match="REVIEW_ORIGIN"):
        pk.PasskeyAuthority.from_env()
    monkeypatch.setitem(__import__("sys").modules, "webauthn", None)  # the extra isn't installed
    with pytest.raises(SystemExit, match=r"commitguard-mcp\[passkeys\]"):
        pk.PasskeyAuthority(str(tmp_path / "f"), RP_ID, ORIGIN)


def test_review_server_needs_signers_or_passkeys(tmp_path):
    with pytest.raises(SystemExit, match="COMMITGUARD_PASSKEYS"):
        review_app(str(tmp_path / "q.db"), SqliteReviewerTracker, "")
    with pytest.raises(SystemExit, match="isn't a file"):
        review_app(str(tmp_path / "q.db"), SqliteReviewerTracker, str(tmp_path / "missing"))


# --------------------------------------------------------------------------- enrollment
def test_enrollment_appends_to_the_file_and_is_audited(env):
    key = enroll(env)
    creds = pk.PasskeyFile(env["file"]).load()
    assert [(c.name, c.credential_id) for c in creds] == [("bharath", key.cred_id)]
    assert os.listdir(pk.enroll_dir(env["file"])) == []  # the code is gone
    audit = env["conn"].execute("SELECT action FROM audit WHERE action = 'passkey_enrolled'").fetchall()
    assert len(audit) == 1


def test_enrollment_code_is_single_use(env):
    code = pk.create_enrollment(env["file"], "bharath")
    assert env["browser"].post("/passkey/enroll/options", {"code": code})[0] == 200
    status, body = env["browser"].post("/passkey/enroll/options", {"code": code})
    assert status == 403 and "already used" in body["error"]


def test_enrollment_code_expires(env, monkeypatch):
    code = pk.create_enrollment(env["file"], "bharath", now=time.time() - pk.ENROLL_LIFETIME_SECONDS - 1)
    status, body = env["browser"].post("/passkey/enroll/options", {"code": code})
    assert status == 403 and "expired" in body["error"]


def test_enrollment_ticket_expires_with_its_code(env, monkeypatch):
    code = pk.create_enrollment(env["file"], "bharath")
    _, opts = env["browser"].post("/passkey/enroll/options", {"code": code})
    later = time.time() + pk.ENROLL_LIFETIME_SECONDS + 5
    monkeypatch.setattr(pk.time, "time", lambda: later)
    status, body = env["browser"].post("/passkey/enroll", {"ticket": opts["ticket"],
                                                           "credential": SoftAuthenticator().create(opts["publicKey"])})
    assert status == 403 and "expired" in body["error"]


def test_wrong_or_missing_codes(env):
    for code in ("", "AAAA-BBBB", None, 12345):
        assert env["browser"].post("/passkey/enroll/options", {"code": code})[0] == 403
    with pytest.raises(ValueError):
        pk.create_enrollment(env["file"], "bad name!")


def test_codes_are_case_and_dash_insensitive(env):
    code = pk.create_enrollment(env["file"], "bharath")
    assert env["browser"].post("/passkey/enroll/options", {"code": code.lower().replace("-", " ")})[0] == 200


def test_enrollment_needs_user_verification_and_presence(env):
    for kw in ({"uv": False}, {"up": False}):
        code = pk.create_enrollment(env["file"], "bharath")
        _, opts = env["browser"].post("/passkey/enroll/options", {"code": code})
        status, _ = env["browser"].post("/passkey/enroll", {"ticket": opts["ticket"],
                                                            "credential": SoftAuthenticator().create(opts["publicKey"],
                                                                                                     **kw)})
        assert status == 403
    assert pk.PasskeyFile(env["file"]).load() == []


def test_enrollment_checks_origin_and_rp_id(env):
    for kw in ({"origin": "https://evil.example"}, {"rp_id": "evil.example"}):
        code = pk.create_enrollment(env["file"], "bharath")
        _, opts = env["browser"].post("/passkey/enroll/options", {"code": code})
        cred = SoftAuthenticator().create(opts["publicKey"], **kw)
        assert env["browser"].post("/passkey/enroll", {"ticket": opts["ticket"], "credential": cred})[0] == 403
    assert pk.PasskeyFile(env["file"]).load() == []


def test_enrollment_completes_once_and_a_passkey_enrolls_once(env):
    code = pk.create_enrollment(env["file"], "bharath")
    _, opts = env["browser"].post("/passkey/enroll/options", {"code": code})
    key = SoftAuthenticator()
    cred = key.create(opts["publicKey"])
    assert env["browser"].post("/passkey/enroll", {"ticket": opts["ticket"], "credential": cred})[0] == 200
    status, body = env["browser"].post("/passkey/enroll", {"ticket": opts["ticket"], "credential": cred})
    assert status == 403 and "already" in body["error"]
    # The same authenticator can't be re-bound to another reviewer name.
    code = pk.create_enrollment(env["file"], "mallory")
    _, opts = env["browser"].post("/passkey/enroll/options", {"code": code})
    status, body = env["browser"].post("/passkey/enroll", {"ticket": opts["ticket"],
                                                           "credential": key.create(opts["publicKey"])})
    assert status == 403 and "already enrolled" in body["error"]
    assert [c.name for c in pk.PasskeyFile(env["file"]).load()] == ["bharath"]


def test_expired_codes_are_tidied(env):
    pk.create_enrollment(env["file"], "old", now=time.time() - 10_000)
    with open(os.path.join(pk.enroll_dir(env["file"]), "junk.json"), "w") as f:
        f.write("{not json")
    pk.create_enrollment(env["file"], "new")
    assert len(os.listdir(pk.enroll_dir(env["file"]))) == 2  # the junk stays, the expired one goes


# --------------------------------------------------------------------------- decisions
def test_passkey_approval_goes_through_the_reviewer_client(env):
    key = enroll(env)
    opts = options(env, env["p2"])
    assert env["p2"] in opts["message"] and opts["message"].startswith("commitguard-decision:v2:approve:")
    assert opts["publicKey"]["userVerification"] == "required"
    status, body = decide(env, opts, key.get(opts["publicKey"]))
    assert status == 200, body
    assert body["state"] == "approved" and body["reviewer"] == "bharath (passkey)"
    assert body["human_verified"] is True and body["reviewer_verified"] is True
    assert env["conn"].execute("SELECT owner FROM issues WHERE id = 'ENG-104'").fetchone()[0] == "mei"
    row = env["conn"].execute("SELECT detail FROM audit WHERE action = 'approve'").fetchone()
    assert '"human_verified": true' in row[0]


def test_passkey_reject(env):
    key = enroll(env)
    opts = options(env, env["p1"], "reject")
    status, body = decide(env, opts, key.get(opts["publicKey"]), reason="no")
    assert status == 200 and body["state"] == "rejected" and body["human_verified"] is True


def test_leak_sign_off_is_part_of_the_confirmation(env):
    env["conn"].execute("UPDATE proposals SET leak_sources = ? WHERE id = ?", ('["acme/secret"]', env["p1"]))
    env["conn"].commit()
    key = enroll(env)
    opts = options(env, env["p1"], "approve")
    status, body = decide(env, opts, key.get(opts["publicKey"]))
    assert status == 403 and "allow-leak" in body["error"]
    opts = options(env, env["p1"], "approve+leak")
    status, body = decide(env, opts, key.get(opts["publicKey"]))
    assert status == 200 and body["state"] == "approved"


def test_replayed_assertion_is_refused(env):
    key = enroll(env, key=SoftAuthenticator(counter=None))  # synced passkey: no counter to help
    opts = options(env, env["p1"], "reject")
    cred = key.get(opts["publicKey"])
    assert decide(env, opts, cred)[0] == 200
    status, body = decide(env, opts, cred)
    assert status == 403 and "already used" in body["error"]


def test_replay_against_a_reopened_proposal_is_refused(env):
    """Even if the proposal were pending again with the same digest, the spent challenge stays spent."""
    key = enroll(env)
    opts = options(env, env["p2"], "reject")
    cred = key.get(opts["publicKey"])
    assert decide(env, opts, cred)[0] == 200
    env["conn"].execute("UPDATE proposals SET state = 'pending', decided_at = NULL WHERE id = ?", (env["p2"],))
    env["conn"].commit()
    status, body = decide(env, opts, cred)
    assert status == 403 and "already used" in body["error"] and state(env, env["p2"]) == "pending"


def test_a_challenge_for_proposal_a_cannot_decide_b(env):
    key = enroll(env)
    opts_a, opts_b = options(env, env["p1"]), options(env, env["p2"])
    cred_for_a = key.get(opts_a["publicKey"])
    status, body = decide(env, opts_b, cred_for_a)  # B's ticket, A's assertion
    assert status == 403 and "challenge" in body["error"].lower()
    # Rewriting the ticket to name B breaks its seal.
    payload, mac = opts_a["ticket"].split(".")
    data = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    data["p"] = env["p2"]
    forged = b64u(json.dumps(data, sort_keys=True, separators=(",", ":")).encode()) + "." + mac
    status, body = decide(env, {"ticket": forged}, cred_for_a)
    assert status == 403 and "not issued by this server" in body["error"]
    assert state(env, env["p1"]) == state(env, env["p2"]) == "pending"


def test_approve_confirmation_cannot_reject_or_vice_versa(env):
    key = enroll(env)
    approve, reject = options(env, env["p1"], "approve"), options(env, env["p1"], "reject")
    assert decide(env, reject, key.get(approve["publicKey"]))[0] == 403
    assert state(env, env["p1"]) == "pending"


def test_stale_challenge_is_refused(env, monkeypatch):
    key = enroll(env)
    opts = options(env, env["p2"])
    cred = key.get(opts["publicKey"])
    later = time.time() + 901
    monkeypatch.setattr(pk.time, "time", lambda: later)
    status, body = decide(env, opts, cred)
    assert status == 403 and "expired" in body["error"]


def test_proposal_edited_after_the_challenge_is_refused(env):
    key = enroll(env)
    opts = options(env, env["p2"])
    cred = key.get(opts["publicKey"])
    env["conn"].execute("UPDATE proposals SET changes = ? WHERE id = ?", ('{"owner": "mallory"}', env["p2"]))
    env["conn"].commit()
    status, _ = decide(env, opts, cred)
    assert status == 403
    assert env["conn"].execute("SELECT owner FROM issues WHERE id = 'ENG-104'").fetchone()[0] != "mallory"


def test_wrong_origin_or_rp_id_is_refused(env):
    key = enroll(env)
    for kw in ({"origin": "https://evil.example"}, {"origin": "http://localhost:9999"}, {"rp_id": "evil.example"}):
        opts = options(env, env["p2"])
        status, body = decide(env, opts, key.get(opts["publicKey"], **kw))
        assert status == 403, kw
    assert state(env, env["p2"]) == "pending"


def test_missing_user_verification_or_presence_is_refused(env):
    key = enroll(env)
    for kw in ({"uv": False}, {"up": False}):
        opts = options(env, env["p2"])
        status, body = decide(env, opts, key.get(opts["publicKey"], **kw))
        assert status == 403 and ("verif" in body["error"] or "present" in body["error"]), body
    assert state(env, env["p2"]) == "pending"


def test_counter_regression_is_refused(env):
    key = enroll(env, key=SoftAuthenticator(counter=1))
    opts = options(env, env["p1"])
    assert decide(env, opts, key.get(opts["publicKey"], counter=10))[0] == 200
    assert pk.PasskeyFile(env["file"]).find(key.cred_id).sign_count == 10
    opts = options(env, env["p2"], "reject")
    status, body = decide(env, opts, key.get(opts["publicKey"], counter=7))  # a clone with an older count
    assert status == 403 and "count" in body["error"]
    opts = options(env, env["p2"], "reject")
    status, body = decide(env, opts, key.get(opts["publicKey"], counter=0))  # dropped to zero
    assert status == 403 and state(env, env["p2"]) == "pending"
    opts = options(env, env["p2"], "reject")
    assert decide(env, opts, key.get(opts["publicKey"], counter=11))[0] == 200


def test_counter_race_is_refused_under_the_lock(tmp_path):
    f = pk.PasskeyFile(str(tmp_path / "f"))
    f.add(pk.Credential("bharath", b"id1", b"key", 5))
    f.advance(b"id1", 6)
    with pytest.raises(PermissionError, match="backwards"):
        f.advance(b"id1", 6)
    with pytest.raises(PermissionError, match="no longer enrolled"):
        f.advance(b"nope", 9)
    f.add(pk.Credential("zero", b"id2", b"key", 0))
    f.advance(b"id2", 0)  # synced passkeys: both zero, nothing to compare
    assert f.find(b"id2").sign_count == 0


def test_unknown_passkey_and_garbage_are_refused(env):
    enroll(env)
    opts = options(env, env["p2"])
    stranger = SoftAuthenticator()
    assert decide(env, opts, stranger.get(opts["publicKey"]))[1]["error"] == "this passkey is not enrolled"
    for cred in (None, "x", {}, {"id": "!!"}, {"rawId": "A" * 5000}, {"id": b64u(b"x"), "response": 3}):
        assert decide(env, opts, cred)[0] == 403
    for ticket in (None, "", "a.b.c", "x" * 5000, "abc.def", 7):
        assert env["browser"].post("/passkey/decision", {"ticket": ticket, "credential": {}})[0] == 403
    assert state(env, env["p2"]) == "pending"


def test_signature_from_another_key_with_an_enrolled_id_is_refused(env):
    key = enroll(env)
    opts = options(env, env["p2"])
    impostor = SoftAuthenticator()
    impostor.cred_id = key.cred_id  # credential ids are public; the private key isn't
    status, body = decide(env, opts, impostor.get(opts["publicKey"]))
    assert status == 403 and state(env, env["p2"]) == "pending"


def test_a_failed_verified_decision_retires_the_proposal_digest(env):
    key = enroll(env)
    env["conn"].execute("UPDATE issues SET owner = 'someone-else' WHERE id = 'ENG-104'")  # drift
    env["conn"].commit()
    before = proposal_digest(env["conn"].execute("SELECT * FROM proposals WHERE id = ?", (env["p2"],)).fetchone())
    opts = options(env, env["p2"])
    assert decide(env, opts, key.get(opts["publicKey"]))[0] == 409
    after = proposal_digest(env["conn"].execute("SELECT * FROM proposals WHERE id = ?", (env["p2"],)).fetchone())
    assert before != after and state(env, env["p2"]) == "pending"


def test_options_for_unknown_or_decided_proposals(env):
    b = env["browser"]
    assert b.post("/passkey/decision/options", {"proposal_id": "p_nope", "decision": "approve"})[0] == 404
    assert b.post("/passkey/decision/options", {"proposal_id": env["p1"], "decision": "merge"})[0] == 409
    env["conn"].execute("UPDATE proposals SET state = 'rejected' WHERE id = ?", (env["p1"],))
    env["conn"].commit()
    assert b.post("/passkey/decision/options", {"proposal_id": env["p1"], "decision": "approve"})[0] == 409
    assert b.post("/passkey/nothing", {})[0] == 404


def test_ssh_decisions_are_off_without_signers(env):
    status = env["browser"].post("/decisions", {"proposal_id": env["p1"], "decision": "approve",
                                                "signature": "-----BEGIN SSH SIGNATURE-----"})[0]
    assert status == 403


# --------------------------------------------------------------------------- the ReviewerClient seam
def test_verified_decision_must_match_the_stored_proposal(env):
    conn = env["conn"]
    row = conn.execute("SELECT * FROM proposals WHERE id = ?", (env["p2"],)).fetchone()
    good = VerifiedDecision("bharath", "passkey", "approve", env["p2"], proposal_digest(row), True)
    reviewer = ReviewerClient(conn, SqliteReviewerTracker(conn), "x", require_proof=True)
    for bad in (VerifiedDecision("bharath", "passkey", "reject", env["p2"], proposal_digest(row), True),
                VerifiedDecision("bharath", "passkey", "approve", env["p1"], proposal_digest(row), True),
                VerifiedDecision("bharath", "passkey", "approve", env["p2"], "0" * 64, True)):
        with pytest.raises(PermissionError, match="does not match"):
            reviewer.approve(env["p2"], proof=bad)
    with pytest.raises(PermissionError, match="passkey-confirmed decision is required"):
        reviewer.approve(env["p2"])
    res = reviewer.approve(env["p2"], proof=good)
    assert res["reviewer"] == "bharath (passkey)" and res["human_verified"] is True


def test_ssh_path_does_not_claim_human_verification(env):
    conn = env["conn"]
    res = ReviewerClient(conn, SqliteReviewerTracker(conn), "priya").approve(env["p2"])
    assert res["human_verified"] is False


# --------------------------------------------------------------------------- sessions and CSRF
def test_sign_in_shows_full_text_with_a_safe_cookie(env):
    key = enroll(env)
    b = env["browser"]
    anon = b.call("GET", "/proposals").json()
    assert anon["full"] is False and "Initech" not in json.dumps(anon)
    _, opts = b.post("/passkey/login/options")
    r = b.call("POST", "/passkey/login", {"ticket": opts["ticket"], "credential": key.get(opts["publicKey"])})
    assert r.status_code == 200
    cookie = r.headers["set-cookie"]
    for attr in ("HttpOnly", "SameSite=Strict", "Path=/", "Max-Age=900"):
        assert attr in cookie
    full = b.call("GET", "/proposals").json()
    assert full["full"] is True and full["reviewer"] == "bharath" and "Initech" in json.dumps(full)
    b.post("/passkey/logout")
    assert b.call("GET", "/proposals").json()["full"] is False


def test_https_origins_get_a_host_prefixed_secure_cookie(tmp_path):
    auth = pk.PasskeyAuthority(str(tmp_path / "f"), "example.com", "https://review.example.com")
    app = review_app(str(tmp_path / "q.db"), SqliteReviewerTracker, "", allowed_hosts=["x"], passkeys=auth)
    key = SoftAuthenticator()
    pk.PasskeyFile(auth.file.path).add(pk.Credential("bharath", key.cred_id, key.cose(), 0))
    b = Browser(app, origin="https://review.example.com")

    async def go(path, body):
        async with httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app),
                                      base_url="https://review.example.com") as c:
            return await c.post(path, json=body, headers={"Origin": b.origin})
    opts = asyncio.run(go("/passkey/login/options", {})).json()
    r = asyncio.run(go("/passkey/login", {"ticket": opts["ticket"],
                                          "credential": key.get(opts["publicKey"], origin=b.origin,
                                                                rp_id="example.com")}))
    assert r.status_code == 200
    assert r.headers["set-cookie"].startswith("__Host-cg_session=") and "Secure" in r.headers["set-cookie"]


def test_forged_or_expired_sessions_show_nothing(env, monkeypatch):
    key = enroll(env)
    b = env["browser"]
    b.cookies["cg_session"] = "forged"
    assert b.call("GET", "/proposals").json()["full"] is False
    b.cookies["cg_session"] = "x" * 500
    assert b.call("GET", "/proposals").json()["full"] is False
    b.cookies.clear()
    _, opts = b.post("/passkey/login/options")
    b.post("/passkey/login", {"ticket": opts["ticket"], "credential": key.get(opts["publicKey"])})
    later = time.time() + 901
    import commitguard.review_server as rs
    monkeypatch.setattr(rs.time, "time", lambda: later)
    assert b.call("GET", "/proposals").json()["full"] is False


def test_sign_in_challenge_is_single_use_and_expires(env, monkeypatch):
    key = enroll(env)
    b = env["browser"]
    _, opts = b.post("/passkey/login/options")
    cred = key.get(opts["publicKey"])
    assert b.post("/passkey/login", {"ticket": opts["ticket"], "credential": cred})[0] == 200
    assert b.post("/passkey/login", {"ticket": opts["ticket"], "credential": cred})[0] == 403
    _, opts = b.post("/passkey/login/options")
    cred = key.get(opts["publicKey"])
    later = time.time() + pk.LOGIN_LIFETIME_SECONDS + 5
    monkeypatch.setattr(pk.time, "time", lambda: later)
    assert b.post("/passkey/login", {"ticket": opts["ticket"], "credential": cred})[0] == 403
    # A decision ticket isn't a sign-in ticket.
    monkeypatch.undo()
    dec = options(env, env["p1"])
    assert b.post("/passkey/login", {"ticket": dec["ticket"], "credential": key.get(dec["publicKey"])})[0] == 403


@pytest.mark.parametrize("headers", [
    {"Origin": "https://evil.example"},                        # another site
    {"Origin": "null"},                                         # sandboxed frame
    {"Content-Type": "application/x-www-form-urlencoded"},      # a plain HTML form
    {"Content-Type": "text/plain"},                             # a no-preflight fetch
    {"Sec-Fetch-Site": "cross-site"},
    {"Sec-Fetch-Site": "same-site"},                            # a sibling subdomain
])
def test_csrf_is_refused_on_every_passkey_endpoint(env, headers):
    key = enroll(env)
    b = env["browser"]
    _, good = b.post("/passkey/login/options")
    body = {"ticket": good["ticket"], "credential": key.get(good["publicKey"])}
    for path in ("/passkey/login/options", "/passkey/login", "/passkey/logout", "/passkey/decision/options",
                 "/passkey/decision", "/passkey/enroll/options", "/passkey/enroll"):
        r = b.call("POST", path, body, headers=headers)
        assert r.status_code == 403 and "review page" in r.json()["error"], path
    assert "cg_session" not in b.cookies


def test_missing_origin_is_refused(env):
    async def go():
        async with httpx2.AsyncClient(transport=httpx2.ASGITransport(app=env["app"]), base_url=ORIGIN) as c:
            return await c.post("/passkey/login/options", json={})
    assert asyncio.run(go()).status_code == 403


def test_oversized_and_non_object_bodies(env):
    b = env["browser"]
    assert b.post("/passkey/login/options", [1, 2])[0] == 400
    r = b.call("POST", "/passkey/decision", {"x": "y" * (MAX_BODY + 1)})
    assert r.status_code == 409 and "too large" in r.json()["error"]


# --------------------------------------------------------------------------- the page
def test_review_page_is_self_contained_with_a_strict_csp(env):
    r = env["browser"].call("GET", "/review")
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/html")
    html = r.text
    assert SCRIPT in html and STYLE in html
    csp = r.headers["content-security-policy"]
    assert csp == CSP and "'unsafe-inline'" not in csp and "default-src 'none'" in csp
    assert "frame-ancestors 'none'" in csp and r.headers["x-frame-options"] == "DENY"
    script_hash = base64.b64encode(hashlib.sha256(SCRIPT.encode()).digest()).decode()
    assert f"'sha256-{script_hash}'" in csp
    assert not re.search(r"""(src|href)\s*=\s*["']?https?:""", html)  # no CDN, fonts or images
    assert "innerHTML" not in SCRIPT and "insertAdjacentHTML" not in SCRIPT and "eval(" not in SCRIPT
    assert env["browser"].call("GET", "/enroll").status_code == 200


def test_page_only_exists_in_passkey_mode(tmp_path):
    signers = tmp_path / "allowed_signers"
    signers.write_text("")
    app = review_app(str(tmp_path / "q.db"), SqliteReviewerTracker, str(signers), allowed_hosts=["localhost:8090"])
    b = Browser(app)
    assert b.call("GET", "/review").status_code == 404
    assert b.call("POST", "/passkey/login/options").status_code == 404


def test_host_allowlist_still_applies(env):
    async def go():
        async with httpx2.AsyncClient(transport=httpx2.ASGITransport(app=env["app"]),
                                      base_url="http://evil.example") as c:
            return await c.get("/review")
    assert asyncio.run(go()).status_code == 421


# --------------------------------------------------------------------------- the file format
def test_file_parsing_ignores_comments_and_junk(tmp_path):
    path = tmp_path / "f"
    path.write_text("# comment\n\nbad line\nbharath AAAA AAAA 3\nx!y AAAA AAAA 1\nmei AAAA AAAA -1\n"
                    "mei AA$A AAAA 1\nmei AAAA AAAA 99999999999\n")
    f = pk.PasskeyFile(str(path))
    assert [(c.name, c.sign_count) for c in f.load()] == [("bharath", 3)]
    f.advance(f.load()[0].credential_id, 4)
    text = path.read_text()
    assert text.startswith("# comment\n") and "bharath AAAA AAAA 4" in text


def test_ticket_helpers():
    t = pk.Tickets(b"k" * 32)
    sealed = t.seal({"a": 1})
    assert t.open(sealed) == {"a": 1}
    with pytest.raises(PermissionError, match="not issued"):
        pk.Tickets(b"j" * 32).open(sealed)
    bad_body = b64u(b"[1]")
    import hmac as _h
    mac = b64u(_h.new(b"k" * 32, bad_body.encode(), hashlib.sha256).digest())
    with pytest.raises(PermissionError):
        t.open(f"{bad_body}.{mac}")
    t.spend(b"c", time.time() - 1)
    t.spend(b"d", time.time() + 100)  # the expired one is dropped on the way
    assert not t.was_spent(b"c") and t.was_spent(b"d")


# --------------------------------------------------------------------------- passkey-enroll CLI
import io  # noqa: E402
import socket  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
import urllib.request  # noqa: E402

from commitguard import cli  # noqa: E402


class FakeTerminal(io.StringIO):
    def __init__(self, typed=""):
        super().__init__(typed)


def run_cli(monkeypatch, argv, typed, tty=True):
    shown = FakeTerminal()
    monkeypatch.setattr(sys, "argv", ["commitguard"] + argv)
    monkeypatch.setattr(sys.stdin, "isatty", lambda: tty, raising=False)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: tty, raising=False)
    monkeypatch.setattr(cli, "open_terminal", lambda mode: shown if mode == "w" else FakeTerminal(typed))
    shown.close = lambda: None  # keep it readable after the `with`
    cli.main()
    return shown.getvalue()


def test_enroll_cli_shows_the_code_only_on_the_terminal(tmp_path, monkeypatch, capsys):
    f = str(tmp_path / "allowed_passkeys")
    monkeypatch.setenv("REVIEW_ORIGIN", "https://review.example.com")
    shown = run_cli(monkeypatch, ["passkey-enroll", "--name", "bharath", "--passkeys", f], "bharath\n")
    code = re.search(r"\n    ([A-Z2-7-]{29})\n", shown).group(1)
    assert f"https://review.example.com/enroll#code={code}" in shown
    printed = capsys.readouterr()
    assert code not in printed.out and code not in printed.err and "not in this output" in printed.out
    assert pk.consume_enrollment(f, code)[0] == "bharath"


def test_enroll_cli_needs_the_name_typed_again(tmp_path, monkeypatch):
    f = str(tmp_path / "allowed_passkeys")
    with pytest.raises(SystemExit, match="cancelled"):
        run_cli(monkeypatch, ["passkey-enroll", "--name", "bharath", "--passkeys", f], "\n")
    assert not os.path.exists(pk.enroll_dir(f)) or os.listdir(pk.enroll_dir(f)) == []


def test_enroll_cli_refuses_without_a_terminal(tmp_path, monkeypatch):
    f = str(tmp_path / "allowed_passkeys")
    with pytest.raises(SystemExit, match="interactive terminal"):
        run_cli(monkeypatch, ["passkey-enroll", "--name", "bharath", "--passkeys", f], "bharath\n", tty=False)

    def no_tty(mode):
        raise OSError("no controlling terminal")
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True, raising=False)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True, raising=False)
    monkeypatch.setattr(cli, "open_terminal", no_tty)
    monkeypatch.setattr(sys, "argv", ["commitguard", "passkey-enroll", "--name", "bharath", "--passkeys", f])
    with pytest.raises(SystemExit, match="interactive terminal"):
        cli.main()
    for argv in (["--name", "bad name", "--passkeys", f], ["--name", "bharath", "--passkeys", ""]):
        monkeypatch.setattr(sys, "argv", ["commitguard", "passkey-enroll"] + argv)
        with pytest.raises(SystemExit):
            cli.main()


def test_enroll_cli_run_by_a_process_without_a_terminal_shows_nothing(tmp_path):
    """What an agent's shell tool usually is: pipes, and no controlling terminal."""
    f = str(tmp_path / "allowed_passkeys")
    out = subprocess.run([sys.executable, "-m", "commitguard.cli", "passkey-enroll", "--name", "bharath",
                          "--passkeys", f], input="bharath\n", capture_output=True, text=True, timeout=60,
                         start_new_session=True)
    assert out.returncode != 0 and "interactive terminal" in out.stderr
    assert not os.path.exists(pk.enroll_dir(f))


@pytest.mark.skipif(os.name == "nt", reason="POSIX pseudo-terminal")
def test_enroll_cli_in_a_real_terminal(tmp_path):
    import pty
    import termios

    f = str(tmp_path / "allowed_passkeys")
    leader, follower = pty.openpty()

    def take_terminal():
        os.setsid()
        import fcntl
        fcntl.ioctl(0, termios.TIOCSCTTY, 0)
    proc = subprocess.Popen([sys.executable, "-m", "commitguard.cli", "passkey-enroll", "--name", "bharath",
                             "--passkeys", f], stdin=follower, stdout=follower, stderr=follower,
                            preexec_fn=take_terminal, env=dict(os.environ, REVIEW_ORIGIN=ORIGIN))
    os.close(follower)
    seen = b""
    deadline = time.time() + 30
    while b"continue:" not in seen and time.time() < deadline:
        seen += os.read(leader, 4096)
    os.write(leader, b"bharath\n")
    while True:
        try:
            chunk = os.read(leader, 4096)
        except OSError:
            break
        if not chunk:
            break
        seen += chunk
    proc.wait(30)
    os.close(leader)
    text = seen.decode(errors="replace")
    assert proc.returncode == 0, text
    code = re.search(r"([A-Z2-7]{4}(?:-[A-Z2-7]{4}){5})", text).group(1)
    assert pk.consume_enrollment(f, code)[0] == "bharath"


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_review_server_cli_starts_in_passkey_mode_and_refuses_bad_config(tmp_path):
    port = _free_port()
    db = str(tmp_path / "q.db")
    env = {k: v for k, v in os.environ.items() if k != "COMMITGUARD_APPROVAL_SIGNERS"}
    env.update(COMMITGUARD_PASSKEYS=str(tmp_path / "allowed_passkeys"), REVIEW_PORT=str(port),
               REVIEW_RP_ID="localhost", REVIEW_ORIGIN=f"http://localhost:{port}")
    bad = subprocess.run([sys.executable, "-m", "commitguard.cli", "--db", db, "review-server"],
                         env=dict(env, REVIEW_ORIGIN="http://example.com"), capture_output=True, text=True,
                         timeout=60)
    assert bad.returncode != 0 and "https" in bad.stderr
    proc = subprocess.Popen([sys.executable, "-m", "commitguard.cli", "--db", db, "review-server"], env=env,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(100):
            try:
                req = urllib.request.Request(f"http://127.0.0.1:{port}/review",
                                             headers={"Host": f"localhost:{port}"})
                with urllib.request.urlopen(req, timeout=1) as r:  # noqa: S310 - local test server
                    assert r.status == 200 and b"CommitGuard review" in r.read()
                    break
            except OSError:
                time.sleep(0.2)
        else:
            pytest.fail("review-server didn't start")
    finally:
        proc.terminate()
        proc.wait(10)


def test_a_leaked_cookie_alone_shows_nothing(env):
    """Browsers send localhost cookies to every port: another local server could get the cookie."""
    key = enroll(env)
    b = env["browser"]
    _, opts = b.post("/passkey/login/options")
    b.post("/passkey/login", {"ticket": opts["ticket"], "credential": key.get(opts["publicKey"])})
    assert b.call("GET", "/proposals").json()["full"] is True
    view = b.view
    b.view = None
    assert b.call("GET", "/proposals").json()["full"] is False  # cookie only
    b.view, cookies = view, dict(b.cookies)
    b.cookies.clear()
    assert b.call("GET", "/proposals").json()["full"] is False  # view token only
    b.cookies.update(cookies)
    b.view = "wrong"
    assert b.call("GET", "/proposals").json()["full"] is False


def test_what_the_reviewer_read_is_what_they_confirm(env):
    enroll(env)
    b = env["browser"]
    row = env["conn"].execute("SELECT * FROM proposals WHERE id = ?", (env["p2"],)).fetchone()
    shown = proposal_digest(row)
    assert b.post("/passkey/decision/options", {"proposal_id": env["p2"], "decision": "approve",
                                                "digest": shown})[0] == 200
    env["conn"].execute("UPDATE proposals SET rationale = 'changed' WHERE id = ?", (env["p2"],))
    env["conn"].commit()
    status, body = b.post("/passkey/decision/options", {"proposal_id": env["p2"], "decision": "approve",
                                                        "digest": shown})
    assert status == 409 and "changed since you loaded it" in body["error"]


def test_tickets_are_not_interchangeable(env):
    key = enroll(env)
    b = env["browser"]
    _, login = b.post("/passkey/login/options")
    status, body = decide(env, login, key.get(login["publicKey"]))
    assert status == 403 and "not a decision challenge" in body["error"]
    code = pk.create_enrollment(env["file"], "mei")
    _, enr = b.post("/passkey/enroll/options", {"code": code})
    assert b.post("/passkey/login", {"ticket": enr["ticket"], "credential": key.get(login["publicKey"])})[0] == 403
    assert b.post("/passkey/enroll", {"ticket": login["ticket"], "credential": {}})[0] == 403
