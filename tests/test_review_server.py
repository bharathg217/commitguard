"""The broker's reviewer process: holds the write credential, applies only signed decisions,
and shows private text (held comments, new titles) only to a signed listing request."""

import asyncio
import base64
import os
import shutil
import socket
import subprocess
import sys
import time
import urllib.request

import httpx2
import pytest

from commitguard.demo import seed
from commitguard.review import SqliteReviewerTracker, sign_bytes, sign_decision
from commitguard.review_server import list_message, review_app
from commitguard.store import AgentClient, connect
from commitguard.trackers import SqliteAgentTracker

pytestmark = pytest.mark.skipif(not shutil.which("ssh-keygen"), reason="needs OpenSSH ssh-keygen")


def keypair(tmp_path, name):
    key = tmp_path / name
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", name, "-f", str(key)], check=True)
    return str(key), (tmp_path / f"{name}.pub").read_text().strip()


@pytest.fixture
def broker(tmp_path, monkeypatch):
    human, human_pub = keypair(tmp_path, "human")
    stranger, _ = keypair(tmp_path, "stranger")
    signers = tmp_path / "allowed_signers"
    signers.write_text(f"bharath {human_pub}\n")
    monkeypatch.setenv("COMMITGUARD_APPROVAL_SIGNERS", str(signers))
    db = str(tmp_path / "q.db")
    conn = connect(db)
    seed(conn)
    agent = AgentClient(conn, SqliteAgentTracker(conn), "bot")
    pid = agent.propose("ENG-101", {"title": "Secret: acquiring Initech"}, "rename", ["e"], "r1")["proposal_id"]
    app = review_app(db, SqliteReviewerTracker, str(signers), allowed_hosts=["broker"])
    return {"app": app, "human": human, "stranger": stranger, "pid": pid, "db": db, "signers": str(signers),
            "tmp": tmp_path}


def run(app, method, path, **kw):
    async def go():
        async with httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app), base_url="http://broker") as c:
            r = await c.request(method, path, **kw)
            return r.status_code, r.json()
    return asyncio.run(go())


def digest_of(b):
    _, body = run(b["app"], "GET", "/proposals")
    return next(p["digest"] for p in body["proposals"] if p["id"] == b["pid"])


def test_refuses_to_start_without_signers(tmp_path):
    with pytest.raises(SystemExit):
        review_app(str(tmp_path / "q.db"), SqliteReviewerTracker, "")


def test_unsigned_listing_hides_private_text(broker):
    status, body = run(broker["app"], "GET", "/proposals")
    assert status == 200 and body["full"] is False
    assert "Initech" not in str(body) and body["proposals"][0]["fields"] == ["title"]


def test_signed_listing_shows_everything(broker):
    stamp = int(time.time())
    sig = sign_bytes(list_message(stamp), broker["human"])
    headers = {"X-CommitGuard-Time": str(stamp), "X-CommitGuard-Signature": base64.b64encode(sig.encode()).decode()}
    status, body = run(broker["app"], "GET", "/proposals", headers=headers)
    assert body["full"] is True and "Initech" in str(body)


def test_stale_or_foreign_listing_signatures_are_not_enough(broker):
    old = int(time.time()) - 3600
    sig = sign_bytes(list_message(old), broker["human"])
    h = {"X-CommitGuard-Time": str(old), "X-CommitGuard-Signature": base64.b64encode(sig.encode()).decode()}
    assert run(broker["app"], "GET", "/proposals", headers=h)[1]["full"] is False
    now = int(time.time())
    sig = sign_bytes(list_message(now), broker["stranger"])
    h = {"X-CommitGuard-Time": str(now), "X-CommitGuard-Signature": base64.b64encode(sig.encode()).decode()}
    assert run(broker["app"], "GET", "/proposals", headers=h)[1]["full"] is False
    h = {"X-CommitGuard-Time": str(now), "X-CommitGuard-Signature": "not base64!"}
    assert run(broker["app"], "GET", "/proposals", headers=h)[1]["full"] is False


def test_unsigned_or_foreign_decisions_do_nothing(broker):
    status, body = run(broker["app"], "POST", "/decisions", json={"proposal_id": broker["pid"], "decision": "approve"})
    assert status == 403
    sig = sign_decision("approve", broker["pid"], digest_of(broker), broker["stranger"])
    status, _ = run(broker["app"], "POST", "/decisions",
                    json={"proposal_id": broker["pid"], "decision": "approve", "signature": sig, "allow_leak": True})
    assert status == 403
    assert run(broker["app"], "POST", "/decisions", json={"proposal_id": broker["pid"], "decision": "merge"})[0] == 400
    assert run(broker["app"], "GET", "/proposals")[1]["proposals"][0]["state"] == "pending"


def test_signed_decision_is_applied(broker):
    sig = sign_decision("approve", broker["pid"], digest_of(broker), broker["human"])
    status, body = run(broker["app"], "POST", "/decisions",
                       json={"proposal_id": broker["pid"], "decision": "approve", "signature": sig})
    assert status == 200 and body["reviewer"] == "bharath (signed)"
    conn = connect(broker["db"])
    assert conn.execute("SELECT title FROM issues WHERE id = 'ENG-101'").fetchone()[0] == "Secret: acquiring Initech"


def test_unknown_proposal_and_bad_json(broker):
    assert run(broker["app"], "POST", "/decisions", json={"proposal_id": "p_nope", "decision": "approve",
                                                           "signature": "x"})[0] in (403, 404)
    assert run(broker["app"], "POST", "/decisions", content=b"{not json")[0] == 409
    assert run(broker["app"], "GET", "/nothing")[0] == 404
    assert run(broker["app"], "GET", "/healthz")[0] == 200


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_cli_remote_review_and_approve_end_to_end(broker):
    port = free_port()
    env = dict(os.environ, COMMITGUARD_APPROVAL_SIGNERS=broker["signers"], REVIEW_PORT=str(port))
    proc = subprocess.Popen([sys.executable, "-m", "commitguard.cli", "--db", broker["db"], "review-server"],
                            env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    url = f"http://127.0.0.1:{port}"
    try:
        for _ in range(100):
            try:
                with urllib.request.urlopen(url + "/healthz", timeout=1):  # noqa: S310 - local test server
                    break
            except OSError:
                time.sleep(0.2)
        cli = [sys.executable, "-m", "commitguard.cli", "--db", "unused.db"]
        full = subprocess.run(cli + ["review", "--remote", url, "--sign-with", broker["human"]],
                              capture_output=True, text=True, timeout=60)
        assert full.returncode == 0 and "Initech" in full.stdout
        unsigned = subprocess.run(cli + ["approve", broker["pid"], "--remote", url], capture_output=True, text=True,
                                  timeout=60)
        assert unsigned.returncode == 1 and "must be signed" in unsigned.stderr
        signed = subprocess.run(cli + ["approve", broker["pid"], "--remote", url, "--sign-with", broker["human"]],
                                capture_output=True, text=True, timeout=60)
        assert signed.returncode == 0 and '"reviewer": "bharath (signed)"' in signed.stdout
    finally:
        proc.terminate()
        proc.wait(10)
