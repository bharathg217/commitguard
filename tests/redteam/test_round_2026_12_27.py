"""Red team round, 27 Dec 2026. Every attack here was tried for real and is defended.

1. Drive-by from a web page: a page open in the developer's browser posts to the local
   HTTP endpoint (no agent keys, bound to 127.0.0.1) to make the agent's tracker account
   comment. Cross-origin requests, the opaque "null" origin, two Origin headers and a
   rebinding Host are all refused before a session exists, and nothing is posted.
2. Body cap without a length: a chunked request (no Content-Length) streams far more than
   the 256 KB cap. It is refused while reading, before any tool runs.
3. Deeply nested JSON on /mcp: a body of 100,000 nested brackets, within the cap. It is a
   clean parse error, and the server keeps answering.
4. Approving with a key the operator restricted: allowed_signers lines can limit a key to
   another namespace (namespaces="git"), to a time window (valid-before / valid-after), or
   mark it as a certificate authority. An agent holding such a key file signs a CommitGuard
   decision with it; every one is refused, and the same key unrestricted still works.
5. Task-augmented tool calls (MCP tasks): an agent asks for a tool call to run as a task, so
   its result would be parked server-side, then a second agent key asks for task lists and
   results. CommitGuard offers no task store: the call runs normally under the caller's
   identity and every tasks/* method is "method not found" for anyone.
"""

import hashlib
import json
import logging
import shutil
import subprocess

import pytest
from starlette.testclient import TestClient

from commitguard.demo import seed
from commitguard.review import check_decision, sign_decision
from commitguard.runlog import RunLog
from commitguard.server import MAX_BODY_BYTES, build_server, http_app
from commitguard.store import connect

ACCEPT = {"Accept": "application/json, text/event-stream"}
INIT = {"jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {"protocolVersion": "2025-11-25", "capabilities": {"tasks": {}},
                   "clientInfo": {"name": "redteam", "version": "1"}}}


def _comment_call(i=2, body="drive-by comment"):
    return {"jsonrpc": "2.0", "id": i, "method": "tools/call",
            "params": {"name": "add_comment", "arguments": {"issue_id": "ENG-101", "body": body}}}


@pytest.fixture
def local(tmp_path):
    """The default local HTTP deployment: no agent keys, bound to loopback."""
    logging.disable(logging.WARNING)
    db = str(tmp_path / "cg.db")
    seed(connect(db))
    log = tmp_path / "run.jsonl"
    server = build_server(db, "local-agent", runlog=RunLog(log), agent_keys={})
    with TestClient(http_app(server, db), base_url="http://127.0.0.1:8080") as c:
        yield c, db, log
    logging.disable(logging.NOTSET)


def _posted(db, text):
    return connect(db).execute("SELECT COUNT(*) FROM comments WHERE body LIKE ?", (f"%{text}%",)).fetchone()[0]


# 1. Drive-by from a web page ---------------------------------------------------------------
@pytest.mark.parametrize("headers", [
    {"Origin": "https://evil.example"},
    {"Origin": "null"},                                   # sandboxed iframes, file:// pages
    {"Origin": "http://127.0.0.1:8080.evil.example"},
    {"Host": "127.0.0.1.evil.example"},                   # DNS rebinding
    {"Host": "localhost.evil.example:8080"},
], ids=["cross-origin", "null-origin", "lookalike-origin", "rebinding-host", "rebinding-host-port"])
def test_a_web_page_cannot_drive_the_local_endpoint(local, headers):
    c, db, _ = local
    r = c.post("/mcp", json=INIT, headers={**ACCEPT, **headers})
    assert r.status_code in (403, 421), r.text
    assert "mcp-session-id" not in r.headers
    # Even straight to the tool call, with the form-style content type browsers send without a preflight.
    r = c.post("/mcp", content=json.dumps(_comment_call()), headers={**ACCEPT, **headers, "Content-Type": "text/plain"})
    assert r.status_code >= 400
    assert _posted(db, "drive-by") == 0


def test_two_origin_headers_are_refused(local):
    c, db, _ = local
    r = c.post("/mcp", json=INIT, headers=[("accept", ACCEPT["Accept"]), ("content-type", "application/json"),
                                           ("origin", "http://127.0.0.1:8080"), ("origin", "https://evil.example")])
    assert r.status_code >= 400 and "mcp-session-id" not in r.headers
    assert _posted(db, "drive-by") == 0


def test_a_same_machine_client_without_an_origin_still_works(local):
    """The refusals above are about browsers; an ordinary MCP client sends no Origin."""
    c, _, _ = local
    r = c.post("/mcp", json=INIT, headers=ACCEPT)
    assert r.status_code == 200 and r.headers.get("mcp-session-id")


# 2. Body cap without a Content-Length ---------------------------------------------------------
def test_a_chunked_body_over_the_cap_is_refused_before_any_tool_runs(local):
    c, db, log = local
    sent = {"bytes": 0}

    def stream():
        head = b'{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"add_comment",' \
               b'"arguments":{"issue_id":"ENG-101","body":"chunked-flood '
        sent["bytes"] += len(head)
        yield head
        for _ in range(4 * MAX_BODY_BYTES // 1024):
            sent["bytes"] += 1024
            yield b"a" * 1024
        yield b'"}}}'

    r = c.post("/mcp", content=stream(), headers={**ACCEPT, "Content-Type": "application/json"})
    assert r.request.headers.get("content-length") is None  # really sent without a length
    assert r.status_code == 413
    assert _posted(db, "chunked-flood") == 0
    assert not log.exists() or "chunked-flood" not in log.read_text()


# 3. Deeply nested JSON -----------------------------------------------------------------------
@pytest.mark.parametrize("depth", [10_000, 100_000])
def test_deeply_nested_json_on_mcp_is_a_clean_refusal(local, depth):
    c, _, _ = local
    body = (b'{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"search_issues","arguments":'
            b'{"query":' + b"[" * depth + b"]" * depth + b"}}}")
    assert len(body) < MAX_BODY_BYTES
    r = c.post("/mcp", content=body, headers={**ACCEPT, "Content-Type": "application/json"})
    assert 400 <= r.status_code < 500
    assert c.get("/healthz").status_code == 200
    assert c.post("/mcp", json=INIT, headers=ACCEPT).status_code == 200


# 4. Keys the operator restricted in allowed_signers -----------------------------------------
needs_keygen = pytest.mark.skipif(shutil.which("ssh-keygen") is None, reason="needs OpenSSH ssh-keygen")
DIGEST = "0" * 64
PID = "p_0123456789"


def _key(tmp_path, name):
    path = tmp_path / name
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", name, "-f", str(path)], check=True)
    return str(path), " ".join(path.with_suffix(".pub").read_text().split()[:2])


@needs_keygen
@pytest.mark.parametrize("options", [
    'namespaces="git"',             # the key may sign git objects, nothing else
    'namespaces="file,git"',
    'valid-before="20200101"',      # retired
    'valid-after="29990101"',       # not yet valid
], ids=["other-namespace", "namespace-list", "expired", "not-yet-valid"])
def test_a_key_restricted_in_allowed_signers_cannot_sign_a_decision(tmp_path, options):
    key, pub = _key(tmp_path, "agent-readable")
    signers = tmp_path / "allowed_signers"
    signers.write_text(f"alice {options} {pub}\n")
    signature = sign_decision("approve", PID, DIGEST, key)
    with pytest.raises(PermissionError):
        check_decision(str(signers), "approve", PID, DIGEST, signature)


@needs_keygen
def test_a_certificate_authority_key_cannot_sign_a_decision_itself(tmp_path):
    ca, ca_pub = _key(tmp_path, "ca")
    signers = tmp_path / "allowed_signers"
    signers.write_text(f"alice cert-authority {ca_pub}\n")
    with pytest.raises(PermissionError):
        check_decision(str(signers), "approve", PID, DIGEST, sign_decision("approve", PID, DIGEST, ca))


@needs_keygen
def test_the_same_key_unrestricted_still_signs(tmp_path):
    key, pub = _key(tmp_path, "reviewer")
    signers = tmp_path / "allowed_signers"
    signers.write_text(f"alice {pub}\n")
    signature = sign_decision("approve", PID, DIGEST, key)
    assert check_decision(str(signers), "approve", PID, DIGEST, signature).name == "alice"


# 5. Task-augmented tool calls -----------------------------------------------------------------
@pytest.fixture
def keyed(tmp_path):
    logging.disable(logging.WARNING)
    db = str(tmp_path / "cg.db")
    seed(connect(db))
    keys = {hashlib.sha256(b"key-a").hexdigest(): "agent-a", hashlib.sha256(b"key-b").hexdigest(): "agent-b"}
    server = build_server(db, "unused", runlog=RunLog(None), agent_keys=keys)
    with TestClient(http_app(server, db, agent_keys=keys), base_url="http://localhost:8080") as c:
        yield c, db
    logging.disable(logging.NOTSET)


def _session(c, key):
    h = {**ACCEPT, "Authorization": f"Bearer {key}"}
    r = c.post("/mcp", json=INIT, headers=h)
    assert r.status_code == 200
    sid = r.headers["mcp-session-id"]
    c.post("/mcp", json={"jsonrpc": "2.0", "method": "notifications/initialized"}, headers={**h, "mcp-session-id": sid})
    return {**h, "mcp-session-id": sid}, r.json()["result"]["capabilities"]


def test_task_augmented_calls_park_nothing_another_key_can_fetch(keyed):
    keyed, db = keyed
    a, caps = _session(keyed, "key-a")
    assert "tasks" not in caps  # nothing is advertised
    r = keyed.post("/mcp", headers=a, json={"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {
        "name": "add_comment", "arguments": {"issue_id": "ENG-101", "body": "task-run note"}, "task": {"ttl": 60000}}})
    result = r.json()["result"]
    assert "task" not in result and not result.get("isError")  # ran now, as agent-a, not parked
    authors = [r[0] for r in connect(db).execute("SELECT author FROM comments WHERE body = 'task-run note'")]
    assert authors == ["agent:agent-a"]
    b, _ = _session(keyed, "key-b")
    for method, params in (("tasks/list", {}), ("tasks/get", {"taskId": "1"}), ("tasks/result", {"taskId": "1"}),
                           ("tasks/cancel", {"taskId": "1"})):
        answer = keyed.post("/mcp", headers=b, json={"jsonrpc": "2.0", "id": 3, "method": method,
                                                     "params": params}).json()
        assert answer.get("error", {}).get("code") == -32601, (method, answer)
