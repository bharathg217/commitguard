"""Regressions for adversarial review round 7 (12 Dec 2026)."""

import base64
import shutil
import subprocess
import time

import pytest

from commitguard import sshsig
from commitguard.store import AgentClient, connect, prepare_comment
from commitguard.trackers import GitHubAgentTracker

needs_ssh = pytest.mark.skipif(not shutil.which("ssh-keygen"), reason="needs OpenSSH")


def sign(tmp_path, keytype, message=b"hello", namespace="commitguard"):
    key = tmp_path / f"k_{keytype.replace('-', '')}"
    args = ["ssh-keygen", "-q", "-N", "", "-f", str(key), "-t", keytype] + (["-b", "2048"] if keytype == "rsa" else [])
    subprocess.run(args, check=True, stdin=subprocess.DEVNULL)
    msg = tmp_path / f"m_{keytype}"
    msg.write_bytes(message)
    subprocess.run(["ssh-keygen", "-Y", "sign", "-n", namespace, "-f", str(key), str(msg)], check=True,
                   capture_output=True, stdin=subprocess.DEVNULL)
    return (tmp_path / f"m_{keytype}.sig").read_text(), key


# --- the in-process verifier agrees with ssh-keygen ------------------------------------
@needs_ssh
@pytest.mark.parametrize("keytype", ["ed25519", "ecdsa", "rsa"])
def test_in_process_verifier(tmp_path, keytype):
    sig, _ = sign(tmp_path, keytype)
    assert sshsig.verifies(sig, "commitguard", b"hello") is True
    assert sshsig.verifies(sig, "commitguard", b"hellx") is False
    assert sshsig.verifies(sig, "git", b"hello") is False


def test_garbage_is_not_a_signature():
    for bad in ("", "x", "-----BEGIN SSH SIGNATURE-----\nAAAA\n-----END SSH SIGNATURE-----"):
        assert sshsig.verifies(bad, "commitguard", b"m") is False


# --- S1: a forged signature carrying the reviewer's real public key ----------------------
@needs_ssh
def test_forged_signature_with_a_real_public_key_never_starts_ssh_keygen(tmp_path, monkeypatch):
    from commitguard import review
    real, key = sign(tmp_path, "ed25519")
    signers = tmp_path / "allowed_signers"
    signers.write_text(f"bharath {(tmp_path / (key.name + '.pub')).read_text().strip()}\n")
    blob = bytearray(base64.b64decode("".join(real.split("-----")[2].split())))
    blob[-5] ^= 0xFF  # corrupt the signature bytes, keep the public key
    forged = ("-----BEGIN SSH SIGNATURE-----\n" + base64.b64encode(bytes(blob)).decode()
              + "\n-----END SSH SIGNATURE-----\n")
    calls = []
    monkeypatch.setattr(review.subprocess, "run", lambda *a, **k: calls.append(a))
    stamp = int(time.time())
    with pytest.raises(PermissionError, match="does not match"):
        review.verify_decision(str(signers), "approve", "p_1", "d" * 64, f"t={stamp}\n{forged}")
    assert calls == []


# --- minors: invisible characters, look-alike dots, double encoding ----------------------
@pytest.mark.parametrize("body", ["https­://evil.example", "x͏y", "aㅤb", "leak­@­evil.example"])
def test_more_invisible_characters_are_refused(body):
    with pytest.raises(ValueError):
        prepare_comment(body)


@pytest.mark.parametrize("body", ["ftp:́//evil.example/x", "www。evil。example", "&amp;#104;ttps&amp;#58;//x.y"])
def test_disguised_addresses_are_held_after_a_private_read(tmp_path, body):
    from test_leak_guard import FakeGH
    FakeGH.sent, FakeGH.fail_meta, FakeGH.patched = [], False, {}
    a = AgentClient(connect(tmp_path / "q.db"),
                    GitHubAgentTracker("t", ["acme/app", "acme/secret"], http_cls=FakeGH), "bot")
    a.get("acme/secret#3")
    assert a.comment("acme/secret#4", body, "r1")["state"] == "held"


def test_link_screening_is_linear_time():
    from commitguard.store import _has_address
    for body in ("a" * 3999 + ":", "x@" * 1999, "a." * 1999):
        start = time.perf_counter()
        _has_address(body)
        assert time.perf_counter() - start < 0.05


def test_expired_proposals_are_not_listed(tmp_path):
    from commitguard.demo import seed
    from commitguard.review import ReviewerClient, SqliteReviewerTracker
    from commitguard.trackers import SqliteAgentTracker
    conn = connect(tmp_path / "q.db")
    seed(conn)
    AgentClient(conn, SqliteAgentTracker(conn), "bot").propose("ENG-101", {"owner": "mei"}, "r", ["e"], "r1")
    conn.execute("UPDATE proposals SET expires_at = '2000-01-01T00:00:00+00:00'")
    conn.commit()
    assert ReviewerClient(conn, SqliteReviewerTracker(conn), "x").pending(expire=False) == []
