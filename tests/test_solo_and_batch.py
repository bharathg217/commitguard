"""Solo account (one tracker account for the agent and the reviewer, allowed only with a
signature that shows a person acted) and batch approval (one signature, many proposals).

FIDO2 signatures are built here in software with the exact wire format a security key
produces (PROTOCOL.u2f), so the flags byte can be set either way; ssh-keygen verifies them
just as it verifies a real key's."""

import asyncio
import base64
import hashlib
import json
import shutil
import subprocess
import sys
import time

import httpx2
import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, utils

from commitguard import review, sshsig
from commitguard.demo import seed
from commitguard.review import (
    MAX_BATCH,
    GitHubReviewerTracker,
    ReviewerClient,
    SqliteReviewerTracker,
    batch_items,
    batch_message,
    check_batch,
    check_decision,
    decision_message,
    sign_batch,
    sign_bytes,
    sign_decision,
)
from commitguard.review_server import list_message, review_app
from commitguard.store import AgentClient, connect
from commitguard.trackers import GitHubAgentTracker, SqliteAgentTracker
from test_leak_guard import FakeGH

pytestmark = pytest.mark.skipif(not shutil.which("ssh-keygen"), reason="needs OpenSSH ssh-keygen")


# --------------------------------------------------------------------------- key helpers
def _pack(b: bytes) -> bytes:
    return len(b).to_bytes(4, "big") + b


def _mpint(i: int) -> bytes:
    return _pack(i.to_bytes((i.bit_length() + 8) // 8, "big"))


def _armor(blob: bytes) -> str:
    b64 = base64.b64encode(blob).decode()
    return ("-----BEGIN SSH SIGNATURE-----\n" + "\n".join(b64[i:i + 70] for i in range(0, len(b64), 70))
            + "\n-----END SSH SIGNATURE-----\n")


class SkKey:
    """A FIDO2 key (sk-ssh-ed25519 or sk-ecdsa) in software: same public key and signature format."""

    def __init__(self, kind="ed25519"):
        self.app = b"ssh:"
        if kind == "ed25519":
            self.type = b"sk-ssh-ed25519@openssh.com"
            self._k = ed25519.Ed25519PrivateKey.generate()
            point = self._k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
            self.blob = _pack(self.type) + _pack(point) + _pack(self.app)
        else:
            self.type = b"sk-ecdsa-sha2-nistp256@openssh.com"
            self._k = ec.generate_private_key(ec.SECP256R1())
            point = self._k.public_key().public_bytes(serialization.Encoding.X962,
                                                      serialization.PublicFormat.UncompressedPoint)
            self.blob = _pack(self.type) + _pack(b"nistp256") + _pack(point) + _pack(self.app)
        self.pub = f"{self.type.decode()} {base64.b64encode(self.blob).decode()}"

    def sign(self, message: bytes, flags: int = sshsig.USER_PRESENT, namespace=b"commitguard") -> str:
        data = b"SSHSIG" + _pack(namespace) + _pack(b"") + _pack(b"sha512") + _pack(hashlib.sha512(message).digest())
        counter = (42).to_bytes(4, "big")
        signed = hashlib.sha256(self.app).digest() + bytes([flags]) + counter + hashlib.sha256(data).digest()
        if self.type.startswith(b"sk-ssh-ed25519"):
            raw = self._k.sign(signed)
        else:
            r, s = utils.decode_dss_signature(self._k.sign(signed, ec.ECDSA(hashes.SHA256())))
            raw = _mpint(r) + _mpint(s)
        sig = _pack(self.type) + _pack(raw) + bytes([flags]) + counter
        return _armor(b"SSHSIG" + (1).to_bytes(4, "big") + _pack(self.blob) + _pack(namespace) + _pack(b"")
                      + _pack(b"sha512") + _pack(sig))

    def decision(self, decision, pid, digest, flags=sshsig.USER_PRESENT):
        t = int(time.time())
        return f"t={t}\n" + self.sign(decision_message(decision, pid, digest, t), flags)

    def batch(self, items, flags=sshsig.USER_PRESENT, t=None):
        t = int(time.time()) if t is None else t
        return f"t={t}\n" + self.sign(batch_message(items, t), flags)


def keypair(tmp_path, name, keytype="ed25519"):
    key = tmp_path / name
    subprocess.run(["ssh-keygen", "-q", "-t", keytype, "-N", "", "-C", name, "-f", str(key)], check=True)
    return str(key), (tmp_path / f"{name}.pub").read_text().strip()


def ssh_fingerprint(tmp_path, pub_line):
    f = tmp_path / "fp.pub"
    f.write_text(pub_line + "\n")
    return subprocess.run(["ssh-keygen", "-lf", str(f)], capture_output=True, text=True, check=True).stdout.split()[1]


def audits(conn, action):
    return [json.loads(r[0]) for r in conn.execute("SELECT detail FROM audit WHERE action = ? ORDER BY id", (action,))]


# --------------------------------------------------------------------------- sshsig details
@pytest.mark.parametrize("kind", ["ed25519", "ecdsa"])
def test_fido_signatures_verify_and_expose_their_flags(tmp_path, kind):
    k = SkKey(kind)
    for flags in (0x00, 0x01, 0x05):
        sig = k.sign(b"hello", flags)
        assert sshsig.verifies(sig, "commitguard", b"hello") is True
        assert sshsig.verifies(sig, "commitguard", b"hellx") is False
        d = sshsig.details(sig)
        assert d["sk_flags"] == flags and d["key_type"] == k.type.decode()
        assert d["fingerprint"] == ssh_fingerprint(tmp_path, k.pub)


def test_plain_key_details_have_no_flags_and_match_ssh_keygen_fingerprint(tmp_path):
    key, pub = keypair(tmp_path, "plain")
    sig = sign_bytes(b"hello", key)
    d = sshsig.details(sig)
    assert d["sk_flags"] is None and d["key_type"] == "ssh-ed25519"
    assert d["fingerprint"] == ssh_fingerprint(tmp_path, pub)


def test_details_of_malformed_signatures():
    assert sshsig.details("") is None
    assert sshsig.details("-----BEGIN SSH SIGNATURE-----\nAAAA\n-----END SSH SIGNATURE-----") is None
    k = SkKey()
    blob = bytearray(base64.b64decode("".join(k.sign(b"m").split("-----")[2].split())))
    # Trailing bytes after the counter, or a signature type that isn't the key's: not a FIDO signature.
    extra = bytes(blob[:-4]) + b"\x00"  # cut the counter short
    assert sshsig.details(_armor(extra)) is None


def test_ssh_keygen_itself_accepts_a_fido_signature_without_a_touch(tmp_path):
    """Why CommitGuard reads the flags itself: ssh-keygen -Y verify doesn't check user presence."""
    k = SkKey()
    (tmp_path / "as").write_text(f"bh {k.pub}\n")
    (tmp_path / "m.sig").write_text(k.sign(b"hello", flags=0))
    out = subprocess.run(["ssh-keygen", "-Y", "verify", "-f", str(tmp_path / "as"), "-I", "bh", "-n", "commitguard",
                          "-s", str(tmp_path / "m.sig")], input=b"hello", capture_output=True)
    assert out.returncode == 0


# --------------------------------------------------------------------------- user presence
@pytest.fixture
def fido(tmp_path):
    k = SkKey()
    signers = tmp_path / "allowed_signers"
    signers.write_text(f"bharath {k.pub}\n")
    return k, str(signers)


def test_a_fido_signature_without_a_touch_is_refused_for_every_decision(fido):
    k, signers = fido
    pid, digest = "p_0123456789", "d" * 64
    with pytest.raises(PermissionError, match="without being touched"):
        check_decision(signers, "approve", pid, digest, k.decision("approve", pid, digest, 0))
    signer = check_decision(signers, "approve", pid, digest, k.decision("approve", pid, digest))
    assert signer.name == "bharath" and signer.human_proof == "fido-user-presence"


def test_setting_the_touch_bit_on_an_untouched_signature_breaks_it(fido):
    """The flags byte is signed: an attacker can't turn an untouched signature into a touched one."""
    k, signers = fido
    sig = k.decision("approve", "p_0123456789", "d" * 64, flags=0)
    head, armored = sig.split("\n", 1)
    blob = bytearray(base64.b64decode("".join(armored.split("-----")[2].split())))
    blob[-5] |= sshsig.USER_PRESENT  # the flags byte sits just before the 4-byte counter
    with pytest.raises(PermissionError, match="does not match"):
        check_decision(signers, "approve", "p_0123456789", "d" * 64, head + "\n" + _armor(bytes(blob)))


def test_a_listing_signed_without_a_touch_shows_nothing_private(fido):
    k, signers = fido
    stamp = int(time.time())
    assert review.verify_signed(signers, list_message(stamp), k.sign(list_message(stamp), flags=0)) is None
    assert review.verify_signed(signers, list_message(stamp), k.sign(list_message(stamp))) == "bharath"


# --------------------------------------------------------------------------- solo account
@pytest.fixture
def solo(tmp_path, monkeypatch):
    """The agent and the reviewer hold tokens for the same GitHub account (agent-bot)."""
    FakeGH.sent, FakeGH.fail_meta, FakeGH.patched = [], False, {}
    plain, plain_pub = keypair(tmp_path, "plain")
    touch, touch_pub = keypair(tmp_path, "enclave", "ecdsa")  # stands in for a Secure Enclave key
    sk, sk_ec = SkKey(), SkKey("ecdsa")
    signers = tmp_path / "allowed_signers"
    signers.write_text(f"plainkey {plain_pub}\nenclave {touch_pub}\nyubikey {sk.pub}\nyubikey-ec {sk_ec.pub}\n")
    monkeypatch.setenv("COMMITGUARD_APPROVAL_SIGNERS", str(signers))
    monkeypatch.delenv("COMMITGUARD_TOUCH_KEYS", raising=False)
    conn = connect(tmp_path / "q.db")
    agent = AgentClient(conn, GitHubAgentTracker("t", ["acme/app", "acme/secret"], http_cls=FakeGH), "bot")

    def propose(num, owner="mei"):
        return agent.propose(f"acme/app#{num}", {"owner": owner}, "owns it", ["e"], "r1")["proposal_id"]

    def reviewer(token="t", **kw):
        return ReviewerClient(conn, GitHubReviewerTracker(token, ["acme/app", "acme/secret"], http_cls=FakeGH),
                              "x", **kw)

    return {"conn": conn, "agent": agent, "propose": propose, "reviewer": reviewer, "plain": plain, "sk": sk,
            "sk_ec": sk_ec, "touch": touch, "touch_fp": ssh_fingerprint(tmp_path, touch_pub),
            "signers": str(signers), "tmp": tmp_path}


def test_same_account_with_a_plain_key_is_refused_with_a_clear_reason(solo):
    pid = solo["propose"](1)
    r = solo["reviewer"]()
    before = r.digest(pid)
    with pytest.raises(PermissionError) as err:
        r.approve(pid, signature=sign_decision("approve", pid, before, solo["plain"]))
    msg = str(err.value)
    assert "same tracker account" in msg and "agent on this machine could use a key file" in msg
    assert "FIDO2" in msg and "COMMITGUARD_TOUCH_KEYS" in msg and "own tracker account" in msg
    assert r.pending()[0]["state"] == "pending" and r.digest(pid) != before  # signature retired
    assert ("acme", "1") not in {(k[0], k[1]) for k in FakeGH.patched}


@pytest.mark.parametrize("which", ["sk", "sk_ec"])
def test_same_account_with_a_touched_fido_key_is_allowed_and_audited(solo, which):
    pid = solo["propose"](1)
    r = solo["reviewer"]()
    res = r.approve(pid, signature=solo[which].decision("approve", pid, r.digest(pid)))
    assert res["state"] == "approved" and res["reviewer"].endswith("(signed)")
    [rec] = audits(solo["conn"], "approve")
    assert rec["same_account"] == "fido-user-presence" and rec["fido_user_present"] is True
    assert rec["key"].startswith("SHA256:")


def test_same_account_with_a_declared_touch_key(solo, monkeypatch):
    pid = solo["propose"](1)
    monkeypatch.setenv("COMMITGUARD_TOUCH_KEYS", f" SHA256:{'A' * 43}, {solo['touch_fp']} ")
    r = solo["reviewer"]()
    res = r.approve(pid, signature=sign_decision("approve", pid, r.digest(pid), solo["touch"]))
    assert res["state"] == "approved"
    assert audits(solo["conn"], "approve")[0]["same_account"] == "declared-touch-key"


def test_declaring_one_key_does_not_cover_another(solo):
    pid = solo["propose"](1)
    r = solo["reviewer"](touch_keys=solo["touch_fp"])
    with pytest.raises(PermissionError, match="same tracker account"):
        r.approve(pid, signature=sign_decision("approve", pid, r.digest(pid), solo["plain"]))


def test_declaring_a_fido_key_cannot_excuse_a_missing_touch(solo):
    pid = solo["propose"](1)
    fp = sshsig.fingerprint(solo["sk"].blob)
    r = solo["reviewer"](touch_keys=fp)
    with pytest.raises(PermissionError, match="without being touched"):
        r.approve(pid, signature=solo["sk"].decision("approve", pid, r.digest(pid), flags=0))
    assert r.pending()[0]["state"] == "pending"


def test_same_account_without_signing_is_unchanged(solo, monkeypatch):
    monkeypatch.delenv("COMMITGUARD_APPROVAL_SIGNERS")
    pid = solo["propose"](1)
    r = solo["reviewer"]()
    with pytest.raises(PermissionError, match="same account as the agent's token"):
        r.approve(pid)


def test_different_accounts_still_approve_with_a_plain_key(solo):
    pid = solo["propose"](1)
    r = solo["reviewer"](token="rt")  # bharath's own account
    assert r.approve(pid, signature=sign_decision("approve", pid, r.digest(pid), solo["plain"]))["state"] == "approved"
    assert "same_account" not in audits(solo["conn"], "approve")[0]


def test_malformed_touch_keys_are_an_error_not_ignored(solo, monkeypatch):
    with pytest.raises(ValueError, match="not a SHA256 key fingerprint"):
        solo["reviewer"](touch_keys="SHA256:short")
    monkeypatch.setenv("COMMITGUARD_TOUCH_KEYS", "/etc/touch_keys")
    with pytest.raises(SystemExit, match="COMMITGUARD_TOUCH_KEYS"):
        review_app(str(solo["tmp"] / "q.db"), SqliteReviewerTracker, solo["signers"])


# --------------------------------------------------------------------------- batch approval
@pytest.fixture
def queue(tmp_path, monkeypatch):
    human, human_pub = keypair(tmp_path, "human")
    stranger, _ = keypair(tmp_path, "stranger")
    signers = tmp_path / "allowed_signers"
    signers.write_text(f"bharath {human_pub}\n")
    monkeypatch.setenv("COMMITGUARD_APPROVAL_SIGNERS", str(signers))
    monkeypatch.delenv("COMMITGUARD_TOUCH_KEYS", raising=False)
    db = str(tmp_path / "q.db")
    conn = connect(db)
    seed(conn)
    agent = AgentClient(conn, SqliteAgentTracker(conn), "bot")
    pids = [agent.propose(i, {"owner": o}, "owns it", ["e"], "r1")["proposal_id"]
            for i, o in (("ENG-101", "mei"), ("ENG-102", "sam"), ("ENG-104", "ana"))]
    r = ReviewerClient(conn, SqliteReviewerTracker(conn), "x")
    return {"conn": conn, "agent": agent, "pids": pids, "r": r, "human": human, "stranger": stranger,
            "signers": str(signers), "db": db, "tmp": tmp_path}


def items_of(q, pids):
    return {p: q["r"].digest(p) for p in pids}


def owner(q, issue):
    return q["conn"].execute("SELECT owner FROM issues WHERE id = ?", (issue,)).fetchone()[0]


def test_one_signature_approves_the_whole_set(queue):
    items = items_of(queue, queue["pids"])
    res = queue["r"].approve_batch(items, signature=sign_batch(items, queue["human"]))
    assert res["approved"] == 3 and res["refused"] == 0 and res["reviewer"] == "bharath (signed)"
    assert [owner(queue, i) for i in ("ENG-101", "ENG-102", "ENG-104")] == ["mei", "sam", "ana"]
    [rec] = audits(queue["conn"], "approve_batch")
    assert rec["approved"] == 3 and rec["signer"] == "bharath"
    assert len(audits(queue["conn"], "approve")) == 3  # every proposal is audited on its own too


def test_a_replayed_batch_approves_nothing_more(queue):
    items = items_of(queue, queue["pids"][:2])
    sig = sign_batch(items, queue["human"])
    assert queue["r"].approve_batch(items, signature=sig)["approved"] == 2
    again = queue["r"].approve_batch(items, signature=sig)
    assert again["approved"] == 0 and all("not pending" in x["error"] for x in again["results"])


def test_a_proposal_swapped_into_the_batch_after_signing_breaks_the_signature(queue):
    a, b, c = queue["pids"]
    sig = sign_batch(items_of(queue, [a, b]), queue["human"])
    for forged in (items_of(queue, [a, c]), items_of(queue, [a, b, c]), items_of(queue, [a])):
        with pytest.raises(PermissionError, match="does not match"):
            queue["r"].approve_batch(forged, signature=sig)
    assert {p["state"] for p in queue["r"].pending()} == {"pending"}


def test_a_proposal_changed_after_signing_is_refused_and_the_rest_go_through(queue):
    a, b, c = queue["pids"]
    items = items_of(queue, [a, b, c])
    sig = sign_batch(items, queue["human"])
    queue["conn"].execute("UPDATE proposals SET changes = ? WHERE id = ?", ('{"owner": "mallory"}', b))
    queue["conn"].commit()
    res = queue["r"].approve_batch(items, signature=sig)
    by = {x["proposal_id"]: x for x in res["results"]}
    assert by[a]["state"] == by[c]["state"] == "approved" and by[b]["state"] == "refused"
    assert list(audits(queue["conn"], "approve_batch")[0]["refused"]) == [b]
    assert "not the one in the batch" in by[b]["error"] and owner(queue, "ENG-102") != "mallory"
    # Changing it back doesn't revive the signature: the refusal gave it a new nonce.
    queue["conn"].execute("UPDATE proposals SET changes = ? WHERE id = ?", ('{"owner": "sam"}', b))
    queue["conn"].commit()
    with pytest.raises(PermissionError, match="does not match"):
        queue["r"].approve_batch({b: items[b]}, signature=sig)  # a sub-set is a different message
    replay = queue["r"].approve_batch(items, signature=sig)  # the whole signed set again
    assert replay["approved"] == 0 and queue["r"].digest(b) != items[b]


def test_a_leak_flagged_proposal_is_refused_inside_a_batch(queue):
    a = queue["pids"][0]
    agent = queue["agent"]
    agent.remember("local:SEC-001")
    leaky = agent.propose("ENG-103", {"title": "Initech acquisition closes 3 Jan"}, "rename", ["e"], "r1")
    leaky = leaky["proposal_id"]
    items = items_of(queue, [a, leaky])
    res = queue["r"].approve_batch(items, signature=sign_batch(items, queue["human"]))
    by = {x["proposal_id"]: x for x in res["results"]}
    assert by[a]["state"] == "approved" and by[leaky]["state"] == "refused"
    assert "can't be approved in a batch" in by[leaky]["error"]
    title = queue["conn"].execute("SELECT title FROM issues WHERE id = 'ENG-103'").fetchone()[0]
    assert "Initech" not in title
    assert queue["r"].digest(leaky) != items[leaky]  # retired: the batch signature can't be retried on it
    # Its own approve+leak decision still works.
    ok = queue["r"].approve(leaky, allow_leak=True,
                            signature=sign_decision("approve+leak", leaky, queue["r"].digest(leaky), queue["human"]))
    assert ok["state"] == "approved"


def test_one_failure_does_not_stop_the_others(queue):
    a, b, c = queue["pids"]
    items = items_of(queue, [a, b, c])
    sig = sign_batch(items, queue["human"])
    queue["conn"].execute("UPDATE issues SET owner = 'someone-else' WHERE id = 'ENG-101'")  # drift on a
    queue["conn"].commit()
    res = queue["r"].approve_batch(items, signature=sig)
    by = {x["proposal_id"]: x for x in res["results"]}
    assert by[a]["state"] == "refused" and "changed since" in by[a]["error"]
    assert by[b]["state"] == by[c]["state"] == "approved"
    assert queue["r"].digest(a) != items[a]


def test_batch_and_single_signatures_are_not_interchangeable(queue):
    a = queue["pids"][0]
    items = items_of(queue, [a])
    with pytest.raises(PermissionError, match="does not match"):
        queue["r"].approve(a, signature=sign_batch(items, queue["human"]))
    with pytest.raises(PermissionError, match="does not match"):
        queue["r"].approve_batch(items, signature=sign_decision("approve", a, items[a], queue["human"]))


def test_expired_foreign_and_missing_batch_signatures(queue):
    items = items_of(queue, queue["pids"])
    old = int(time.time()) - 16 * 60
    stale = f"t={old}\n" + sign_bytes(batch_message(items, old), queue["human"])
    with pytest.raises(PermissionError, match="expired"):
        queue["r"].approve_batch(items, signature=stale)
    with pytest.raises(PermissionError, match="not from a key"):
        queue["r"].approve_batch(items, signature=sign_batch(items, queue["stranger"]))
    with pytest.raises(PermissionError, match="signed decision is required"):
        queue["r"].approve_batch(items)
    assert {p["state"] for p in queue["r"].pending()} == {"pending"}


def test_batch_shape_and_cap():
    good = "p_0123456789"
    for bad in ({}, [], "p_0123456789", [good], {good: "x" * 64}, {"p_../etc": "a" * 64},
                {good + ",p_1": "a" * 64}, [{"proposal_id": good, "digest": "a" * 64}] * 2,
                {f"p_{i:010x}": "a" * 64 for i in range(MAX_BATCH + 1)}):
        with pytest.raises(ValueError):
            batch_items(bad)
    assert len(batch_items({f"p_{i:010x}": "a" * 64 for i in range(MAX_BATCH)})) == MAX_BATCH
    assert batch_items([{"proposal_id": good, "digest": "a" * 64}]) == {good: "a" * 64}


def test_the_message_does_not_depend_on_order():
    x = {"p_0000000001": "a" * 64, "p_0000000002": "b" * 64}
    assert batch_message(x, 5) == batch_message(dict(reversed(list(x.items()))), 5)


def test_batch_without_signing_configured_still_checks_each_proposal(queue, monkeypatch):
    monkeypatch.delenv("COMMITGUARD_APPROVAL_SIGNERS")
    queue["agent"].remember("local:SEC-001")
    leaky = queue["agent"].propose("ENG-103", {"title": "Initech"}, "rename", ["e"], "r1")["proposal_id"]
    r = ReviewerClient(queue["conn"], SqliteReviewerTracker(queue["conn"]), "bharath")
    res = r.approve_batch(items_of(queue, [queue["pids"][0], leaky]))
    assert res["approved"] == 1 and res["reviewer"] == "bharath" and res["reviewer_verified"] is False


def test_solo_account_batch_needs_a_touch(solo):
    a, b = solo["propose"](1), solo["propose"](2, "sam")
    r = solo["reviewer"]()
    items = {a: r.digest(a), b: r.digest(b)}
    plain = r.approve_batch(items, signature=sign_batch(items, solo["plain"]))
    assert plain["approved"] == 0 and all("same tracker account" in x["error"] for x in plain["results"])
    items = {a: r.digest(a), b: r.digest(b)}
    with pytest.raises(PermissionError, match="without being touched"):
        r.approve_batch(items, signature=solo["sk"].batch(items, flags=0))
    touched = r.approve_batch(items, signature=solo["sk"].batch(items))
    assert touched["approved"] == 2
    assert {rec["same_account"] for rec in audits(solo["conn"], "approve")} == {"fido-user-presence"}


def test_check_batch_names_the_signer(queue):
    items = items_of(queue, queue["pids"])
    assert check_batch(queue["signers"], items, sign_batch(items, queue["human"])).name == "bharath"


# --------------------------------------------------------------------------- review-server
def run(app, method, path, **kw):
    async def go():
        async with httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app), base_url="http://broker") as c:
            r = await c.request(method, path, **kw)
            return r.status_code, r.json()
    return asyncio.run(go())


def body(items, sig):
    return {"items": [{"proposal_id": k, "digest": v} for k, v in items.items()], "signature": sig}


def test_review_server_batch(queue):
    app = review_app(queue["db"], SqliteReviewerTracker, queue["signers"], allowed_hosts=["broker"])
    items = items_of(queue, queue["pids"])
    assert run(app, "POST", "/decisions/batch", json={"items": []})[0] == 403  # unsigned: refused for free
    sig = sign_batch(items, queue["human"])
    assert run(app, "POST", "/decisions/batch", json={"items": "nope", "signature": sig})[0] == 400
    too_many = [{"proposal_id": f"p_{i:010x}", "digest": "a" * 64} for i in range(MAX_BATCH + 1)]
    assert run(app, "POST", "/decisions/batch", json={"items": too_many, "signature": sig})[0] == 400
    assert run(app, "POST", "/decisions/batch", json=body(items, sign_batch(items, queue["stranger"])))[0] == 403
    assert run(app, "POST", "/decisions/batch", content=b"[1]")[0] == 400
    assert run(app, "POST", "/decisions/batch", content=b"{bad")[0] == 409
    status, res = run(app, "POST", "/decisions/batch", json=body(items, sig))
    assert status == 200 and res["approved"] == 3
    status, res = run(app, "POST", "/decisions/batch", json=body(items, sig))  # replay
    assert status == 200 and res["approved"] == 0


def test_review_server_batch_retires_every_item_when_the_whole_batch_fails(queue):
    def broken(conn):
        raise RuntimeError("tracker down")
    app = review_app(queue["db"], broken, queue["signers"], allowed_hosts=["broker"])
    items = items_of(queue, queue["pids"])
    status, _ = run(app, "POST", "/decisions/batch", json=body(items, sign_batch(items, queue["human"])))
    assert status == 502
    assert all(queue["r"].digest(p) != d for p, d in items.items())


# --------------------------------------------------------------------------- CLI
def cli(*args, env=None):
    return subprocess.run([sys.executable, "-m", "commitguard.cli", *args], capture_output=True, text=True,
                          timeout=60, env=env)


def test_cli_local_batch(queue):
    a, b, c = queue["pids"]
    out = cli("--db", queue["db"], "approve", "--batch", a, b, "--sign-with", queue["human"])
    assert out.returncode == 0, out.stderr
    assert json.loads(out.stdout)["approved"] == 2
    queue["conn"].execute("UPDATE issues SET owner = 'drifted' WHERE id = 'ENG-104'")
    queue["conn"].commit()
    out = cli("--db", queue["db"], "approve", "--batch", c, "--sign-with", queue["human"])
    assert out.returncode == 1 and "1 of 1 proposals were not approved" in out.stderr
    out = cli("--db", queue["db"], "approve", "--batch", a, "--sign-with", queue["human"])
    assert out.returncode == 1 and "not pending" in out.stderr  # refused before anything is signed


def test_cli_batch_refuses_leaks_and_bad_arguments_before_signing(queue):
    queue["agent"].remember("local:SEC-001")
    leaky = queue["agent"].propose("ENG-103", {"title": "Initech"}, "rename", ["e"], "r1")["proposal_id"]
    a = queue["pids"][0]
    out = cli("--db", queue["db"], "approve", "--batch", a, leaky, "--sign-with", queue["human"])
    assert out.returncode == 1 and "leak flag" in out.stderr
    assert cli("--db", queue["db"], "approve", "--batch", a, a, "--sign-with", queue["human"]).returncode == 1
    assert cli("--db", queue["db"], "approve", a, "--batch", a).returncode == 2
    assert cli("--db", queue["db"], "approve").returncode == 2
    assert cli("--db", queue["db"], "approve", "--batch", a, "--allow-leak").returncode == 2
    assert {p["state"] for p in queue["r"].pending()} == {"pending"}


def test_cli_remote_batch_end_to_end(queue):
    import os
    import socket
    import urllib.request
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    env = dict(os.environ, COMMITGUARD_APPROVAL_SIGNERS=queue["signers"], REVIEW_PORT=str(port))
    proc = subprocess.Popen([sys.executable, "-m", "commitguard.cli", "--db", queue["db"], "review-server"],
                            env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    url = f"http://127.0.0.1:{port}"
    try:
        for _ in range(100):
            try:
                with urllib.request.urlopen(url + "/healthz", timeout=1):  # noqa: S310 - local test server
                    break
            except OSError:
                time.sleep(0.2)
        a, b, _ = queue["pids"]
        unsigned = cli("--db", "unused.db", "approve", "--batch", a, b, "--remote", url)
        assert unsigned.returncode == 1 and "must be signed" in unsigned.stderr
        missing = cli("--db", "unused.db", "approve", "--batch", a, "p_ffffffffff", "--remote", url,
                      "--sign-with", queue["human"])
        assert missing.returncode == 1 and "p_ffffffffff" in missing.stderr
        out = cli("--db", "unused.db", "approve", "--batch", a, b, "--remote", url, "--sign-with", queue["human"])
        assert out.returncode == 0, out.stderr
        assert json.loads(out.stdout)["approved"] == 2
    finally:
        proc.terminate()
        proc.wait(10)
