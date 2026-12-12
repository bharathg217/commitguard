"""Real MCP clients against the real server, over both transports.

Every MCP host (Claude Desktop, Claude Code, Cursor, VS Code, Windsurf, Zed, Cline, ...) talks
to a server one of two ways: it starts the server as a process and speaks over stdio, or it
connects to a URL over streamable HTTP. These tests use the official MCP client SDK, the same
protocol those hosts speak, against the server started exactly as a user would start it.
They run on Linux, macOS and Windows in CI.
"""

import asyncio
import os
import socket
import subprocess
import sys
import time
import urllib.request

import pytest
from mcp import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client
from mcp.client.streamable_http import streamable_http_client

TOOLS = {"search_issues", "get_issue", "add_comment", "propose_update", "list_my_proposals", "propose_release"}


def server_env(tmp_path, **extra):
    env = dict(os.environ)
    env.update({"COMMITGUARD_DB": str(tmp_path / "client.db"), "COMMITGUARD_SEED_DEMO": "1",
                "COMMITGUARD_RUNLOG": str(tmp_path / "runlog.jsonl"), "COMMITGUARD_AGENT_ID": "client-test"})
    env.update(extra)
    return env


async def exercise(session: ClientSession) -> dict:
    """What any host does: handshake, discover tools, call them, see refusals."""
    init = await session.initialize()
    tools = {t.name for t in (await session.list_tools()).tools}
    issue = await session.call_tool("get_issue", {"issue_id": "ENG-101"})
    proposal = await session.call_tool("propose_update", {
        "issue_id": "ENG-101", "changes": {"status": "done"}, "rationale": "PR #412 merged", "evidence": ["PR #412"]})
    refused = await session.call_tool("update_issue", {"issue_id": "ENG-101", "status": "done"})
    hidden = await session.call_tool("get_issue", {"issue_id": "SEC-001"})
    return {"name": init.server_info.name, "tools": tools, "issue": issue, "proposal": proposal,
            "refused": refused, "hidden": hidden}


def check(result):
    assert result["name"] == "commitguard"
    assert result["tools"] == TOOLS
    assert not result["issue"].is_error and "ENG-101" in str(result["issue"].content)
    assert not result["proposal"].is_error and "pending" in str(result["proposal"].content)
    assert result["refused"].is_error  # unknown write tool: refused, never executed
    assert result["hidden"].is_error  # private issue: invisible


def test_stdio_client(tmp_path):
    params = StdioServerParameters(command=sys.executable, args=["-m", "commitguard.server"],
                                   env=server_env(tmp_path, COMMITGUARD_TRANSPORT="stdio"))

    async def run():
        async with stdio_client(params) as (read, write), ClientSession(read, write) as session:
            return await exercise(session)

    check(asyncio.run(asyncio.wait_for(run(), 60)))


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture
def http_server(tmp_path):
    port = free_port()
    env = server_env(tmp_path, COMMITGUARD_TRANSPORT="streamable-http", HOST="127.0.0.1", PORT=str(port),
                     COMMITGUARD_RUNLOG="-")
    proc = subprocess.Popen([sys.executable, "-m", "commitguard.server"], env=env,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    base = f"http://127.0.0.1:{port}"
    try:
        for _ in range(100):
            try:
                with urllib.request.urlopen(base + "/readyz", timeout=1) as r:  # noqa: S310 - local test server
                    if r.status == 200:
                        break
            except OSError:
                time.sleep(0.2)
        else:
            raise RuntimeError("server did not become ready")
        yield base
    finally:
        proc.terminate()
        try:
            proc.wait(10)
        except subprocess.TimeoutExpired:
            proc.kill()


def test_streamable_http_client(http_server):
    async def run():
        async with streamable_http_client(http_server + "/mcp") as streams:
            read, write = streams[0], streams[1]
            async with ClientSession(read, write) as session:
                return await exercise(session)

    check(asyncio.run(asyncio.wait_for(run(), 60)))


# --- agent keys: shared HTTP servers authenticate every agent --------------------------
def make_key(name):
    import hashlib
    import secrets
    key = "cgk_" + secrets.token_urlsafe(16)
    return key, f"{name}={hashlib.sha256(key.encode()).hexdigest()}"


@pytest.fixture
def keyed_server(tmp_path):
    key_a, entry_a = make_key("team-a-bot")
    key_b, entry_b = make_key("team-b-bot")
    port = free_port()
    env = server_env(tmp_path, COMMITGUARD_TRANSPORT="streamable-http", HOST="127.0.0.1", PORT=str(port),
                     COMMITGUARD_RUNLOG="-", COMMITGUARD_AGENT_KEYS=f"{entry_a},{entry_b}")
    proc = subprocess.Popen([sys.executable, "-m", "commitguard.server"], env=env,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    base = f"http://127.0.0.1:{port}"
    try:
        for _ in range(100):
            try:
                with urllib.request.urlopen(base + "/readyz", timeout=1) as r:  # noqa: S310 - local test server
                    if r.status == 200:
                        break
            except OSError:
                time.sleep(0.2)
        else:
            raise RuntimeError("server did not become ready")
        yield base, key_a, key_b, tmp_path / "client.db"
    finally:
        proc.terminate()
        try:
            proc.wait(10)
        except subprocess.TimeoutExpired:
            proc.kill()


def test_http_without_a_key_is_refused_at_the_door(keyed_server):
    import urllib.error
    base = keyed_server[0]
    req = urllib.request.Request(base + "/mcp", data=b"{}", method="POST",  # noqa: S310 - local test server
                                 headers={"Content-Type": "application/json", "Host": "127.0.0.1"})
    with pytest.raises(urllib.error.HTTPError) as err:
        urllib.request.urlopen(req, timeout=5)  # noqa: S310 - local test server
    assert err.value.code == 401
    with urllib.request.urlopen(base + "/healthz", timeout=5) as r:  # noqa: S310 - health stays open
        assert r.status == 200
    bad = urllib.request.Request(base + "/mcp", data=b"{}", method="POST",  # noqa: S310 - local test server
                                 headers={"Content-Type": "application/json", "Authorization": "Bearer nope"})
    with pytest.raises(urllib.error.HTTPError) as err:
        urllib.request.urlopen(bad, timeout=5)  # noqa: S310 - local test server
    assert err.value.code == 401


def test_each_key_is_its_own_agent(keyed_server):
    from mcp.client.streamable_http import create_mcp_http_client

    base, key_a, key_b, db = keyed_server

    async def propose_as(key):
        async with create_mcp_http_client(headers={"Authorization": f"Bearer {key}"}) as http, \
                streamable_http_client(base + "/mcp", http_client=http) as streams:
            async with ClientSession(streams[0], streams[1]) as session:
                await session.initialize()
                await session.call_tool("propose_update", {
                    "issue_id": "ENG-101", "changes": {"status": "done"}, "rationale": "merged",
                    "evidence": ["pr/1"]})
                res = await session.call_tool("list_my_proposals", {})
                return res

    asyncio.run(asyncio.wait_for(propose_as(key_a), 60))
    asyncio.run(asyncio.wait_for(propose_as(key_b), 60))
    import sqlite3
    with sqlite3.connect(db) as c:
        agents = sorted(r[0] for r in c.execute("SELECT agent_id FROM proposals"))
    assert agents == ["team-a-bot", "team-b-bot"]


def test_refuses_to_listen_on_a_network_without_keys(tmp_path):
    env = server_env(tmp_path, COMMITGUARD_TRANSPORT="streamable-http", HOST="0.0.0.0",  # noqa: S104 - the point
                     PORT=str(free_port()))
    env.pop("COMMITGUARD_AGENT_KEYS", None)
    env.pop("COMMITGUARD_ALLOW_UNAUTHENTICATED", None)
    out = subprocess.run([sys.executable, "-m", "commitguard.server"], env=env, capture_output=True,
                         text=True, timeout=60)
    assert out.returncode != 0 and "without agent keys" in out.stderr


def test_new_agent_key_prints_a_matching_hash(tmp_path):
    import hashlib
    out = subprocess.run([sys.executable, "-m", "commitguard.cli", "--db", str(tmp_path / "k.db"),
                          "new-agent-key", "ci-bot"], capture_output=True, text=True, timeout=60)
    assert out.returncode == 0
    key = next(w for w in out.stdout.split() if w.startswith("cgk_"))
    assert f"ci-bot={hashlib.sha256(key.encode()).hexdigest()}" in out.stdout


def test_bad_key_config_is_refused(monkeypatch):
    from commitguard.server import agent_keys_from_env
    for bad in ("nohash", "a=xyz", "=" + "0" * 64, "a=" + "g" * 64):
        monkeypatch.setenv("COMMITGUARD_AGENT_KEYS", bad)
        with pytest.raises(ValueError):
            agent_keys_from_env()
