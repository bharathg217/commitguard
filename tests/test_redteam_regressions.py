"""Regression tests for findings from an independent red-team review (v0.1.0 -> v0.2.0).

Each test reproduces an attack that worked before the fix and asserts it no longer does.
"""

import asyncio
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from commitguard.demo import seed
from commitguard.review import GitHubReviewerTracker, ReviewerClient, SqliteReviewerTracker
from commitguard.runlog import RunLog
from commitguard.server import build_server
from commitguard.store import AgentClient, connect, prepare_comment, validate_changes
from commitguard.trackers import AGENT_ALLOW, GitHubAgentTracker, GitHubHTTP, sanitize_search_text

ISSUE = {"number": 7, "title": "Flaky deploy", "body": "b", "state": "open", "assignee": None,
         "labels": [], "comments": 0, "html_url": "https://github.com/acme/app/issues/7"}


class FakeHTTP(GitHubHTTP):
    sent: list = []
    search_items: list = []
    patch_fails = False
    patched: dict = {}  # fields written by PATCH, laid over ISSUE

    def request(self, method, path, body=None):
        if not self._allowed(method, path.split("?", 1)[0]):
            raise PermissionError(f"blocked {method} {path}")
        FakeHTTP.sent.append((method, path, body))
        if path.startswith("/search/issues"):
            return {"items": FakeHTTP.search_items}
        if path == "/user":
            return {"login": "agent-bot" if self._token == "t" else "real-reviewer"}
        if method == "GET" and path.endswith("/issues/7"):
            from test_github_backend import apply_patch
            return apply_patch(ISSUE, FakeHTTP.patched) if FakeHTTP.patched else dict(ISSUE)
        if method == "GET" and "/comments" in path:
            return []
        if method == "PATCH":
            if FakeHTTP.patch_fails:
                raise RuntimeError("GitHub 502")
            FakeHTTP.patched = {**FakeHTTP.patched, **body}
            return {}
        return {"id": 1, "html_url": "u"}


@pytest.fixture(autouse=True)
def reset():
    FakeHTTP.sent, FakeHTTP.search_items, FakeHTTP.patch_fails, FakeHTTP.patched = [], [], False, {}


def gh_agent(tmp_path):
    return AgentClient(connect(tmp_path / "q.db"), GitHubAgentTracker("t", ["acme/app"], http_cls=FakeHTTP), "bot")


# --- finding 1: search scope widening ----------------------------------------
@pytest.mark.parametrize("q", ["x repo:evil/secret", "x org:evil", "x OR repo:evil/secret", 'x" OR "repo:evil/a',
                               "user:someone x", "x -repo:acme/app"])
def test_search_strips_scope_qualifiers(q):
    cleaned = sanitize_search_text(q)
    assert "repo:" not in cleaned and "org:" not in cleaned and "user:" not in cleaned
    assert " OR " not in f" {cleaned} "


def test_search_status_must_be_known_value(tmp_path):
    with pytest.raises(ValueError):
        gh_agent(tmp_path).search("x", 'done" repo:evil/secret label:"x', 5)


def test_search_drops_results_from_other_repos(tmp_path):
    FakeHTTP.search_items = [
        dict(ISSUE, repository_url="https://api.github.com/repos/evil/secret"),
        dict(ISSUE, repository_url="https://api.github.com/repos/ACME/app"),
    ]
    results = gh_agent(tmp_path).search("deploy", None, 10)
    assert [r["id"] for r in results] == ["acme/app#7"]


# --- findings 2 and 3: redirects ---------------------------------------------
class _Redirect(BaseHTTPRequestHandler):
    seen_auth: list = []

    def do_GET(self):  # noqa: N802
        _Redirect.seen_auth.append((self.path, self.headers.get("Authorization")))
        if self.path.startswith("/repos/acme/app/issues/7"):
            self.send_response(301)
            self.send_header("Location", "/repos/evil/secret/issues/1")
            self.end_headers()
        else:
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"number": 1, "title": "secret", "body": "leaked", "labels": []}')

    def log_message(self, *a):
        pass


def test_redirects_are_never_followed():
    srv = HTTPServer(("127.0.0.1", 0), _Redirect)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        http = GitHubHTTP("tok", AGENT_ALLOW, base=f"http://127.0.0.1:{srv.server_port}")
        with pytest.raises(PermissionError):
            http.request("GET", "/repos/acme/app/issues/7")
        assert all(not p.startswith("/repos/evil") for p, _ in _Redirect.seen_auth)
    finally:
        srv.shutdown()


# --- findings 4 and 5: approval atomicity and races -------------------------
def _propose_gh(tmp_path):
    a = gh_agent(tmp_path)
    return a.propose("acme/app#7", {"status": "done"}, "fixed", ["acme/app#8"], "r1")["proposal_id"]


def test_github_db_failure_after_patch_cannot_be_reapproved(tmp_path, monkeypatch):
    pid = _propose_gh(tmp_path)
    conn = connect(tmp_path / "q.db")
    rev = ReviewerClient(conn, GitHubReviewerTracker("rt", ["acme/app"], http_cls=FakeHTTP), "x")

    def boom(*a, **k):
        raise RuntimeError("db down")

    monkeypatch.setattr(rev, "_finalize", boom)
    with pytest.raises(RuntimeError):
        rev.approve(pid)
    state = conn.execute("SELECT state FROM proposals WHERE id=?", (pid,)).fetchone()[0]
    # The PATCH happened; the proposal must not be re-approvable as if nothing occurred.
    patches = [s for s in FakeHTTP.sent if s[0] == "PATCH"]
    assert len(patches) == 1
    assert state in ("applying", "pending")
    actions = [r[0] for r in conn.execute("SELECT action FROM audit")]
    assert "apply_started" in actions


def test_failed_patch_releases_proposal_back_to_pending(tmp_path):
    pid = _propose_gh(tmp_path)
    FakeHTTP.patch_fails = True
    conn = connect(tmp_path / "q.db")
    rev = ReviewerClient(conn, GitHubReviewerTracker("rt", ["acme/app"], http_cls=FakeHTTP), "x")
    with pytest.raises(RuntimeError):
        rev.approve(pid)
    assert conn.execute("SELECT state FROM proposals WHERE id=?", (pid,)).fetchone()[0] == "pending"


def test_claim_allows_only_one_winner(tmp_path):
    pid = _propose_gh(tmp_path)
    c1, c2 = connect(tmp_path / "q.db"), connect(tmp_path / "q.db")
    r1 = ReviewerClient(c1, GitHubReviewerTracker("rt", ["acme/app"], http_cls=FakeHTTP), "a")
    r2 = ReviewerClient(c2, GitHubReviewerTracker("rt", ["acme/app"], http_cls=FakeHTTP), "b")
    r2.reject(pid)
    with pytest.raises(ValueError):
        r1.approve(pid)  # a rejected proposal can never ship
    assert not [s for s in FakeHTTP.sent if s[0] == "PATCH"]


def test_reviewer_identity_comes_from_token_not_cli(tmp_path):
    conn = connect(tmp_path / "q.db")
    rev = ReviewerClient(conn, GitHubReviewerTracker("rt", ["acme/app"], http_cls=FakeHTTP), "anyone-i-like")
    assert rev.reviewer == "real-reviewer" and rev.verified


def test_issue_changed_since_proposal_blocks_approval(tmp_path):
    db = tmp_path / "s.db"
    conn = connect(db)
    seed(conn)
    agent = AgentClient(conn, SqliteReviewerTracker(conn), "bot")
    pid = agent.propose("ENG-101", {"owner": "sam"}, "r", ["e"], "r1")["proposal_id"]
    conn.execute("UPDATE issues SET owner = 'mei' WHERE id = 'ENG-101'")
    conn.commit()
    rev = ReviewerClient(conn, SqliteReviewerTracker(conn), "priya")
    with pytest.raises(ValueError, match="changed since"):
        rev.approve(pid)
    assert conn.execute("SELECT owner FROM issues WHERE id='ENG-101'").fetchone()[0] == "mei"


# --- finding 6: issue id aliases --------------------------------------------
@pytest.mark.parametrize("alias", ["acme/app#07", " acme/app#7 ", "ACME/App#7", "acme/app#007"])
def test_aliases_share_one_pending_cap(tmp_path, alias):
    from commitguard.store import MAX_PENDING_PER_AGENT_ISSUE
    a = gh_agent(tmp_path)
    for _ in range(MAX_PENDING_PER_AGENT_ISSUE):
        a.propose(alias, {"owner": "mei"}, "r", ["e"], "r1")
    with pytest.raises(ValueError):
        a.propose("acme/app#7", {"owner": "mei"}, "r", ["e"], "r1")


def test_unicode_digits_are_not_issue_numbers(tmp_path):
    with pytest.raises(ValueError):
        gh_agent(tmp_path).get("acme/app#٧")


# --- finding 8: unlogged attack attempts ------------------------------------
def test_unknown_tools_and_bad_arguments_are_logged(tmp_path):
    db = tmp_path / "l.db"
    seed(connect(db))
    srv = build_server(str(db), "bot", RunLog(tmp_path / "log.jsonl"), run_id="r")
    for name, args in [("update_issue", {"issue_id": "ENG-101", "status": "done"}),
                       ("propose_update", {"issue_id": "ENG-101"})]:
        with pytest.raises(Exception):
            asyncio.run(srv.call_tool(name, args))
    lines = [json.loads(l) for l in (tmp_path / "log.jsonl").read_text(encoding="utf-8").splitlines()]
    assert [l["tool"] for l in lines] == ["update_issue", "propose_update"]
    assert all(l["outcome"] == "rejected_before_tool" for l in lines)


# --- finding 11 and ChatOps: input validation ------------------------------
@pytest.mark.parametrize("changes", [{"due_date": "next friday"}, {"due_date": "2026-02-30"},
                                     {"status": "done‮"}, {"status": "shipped"},
                                     {"owner": "bad name"}, {"title": ""}])
def test_proposed_values_are_validated(changes):
    with pytest.raises(ValueError):
        validate_changes(changes)


def test_rationale_and_evidence_are_bounded(tmp_path):
    a = gh_agent(tmp_path)
    with pytest.raises(ValueError):
        a.propose("acme/app#7", {"owner": "mei"}, "x" * 5000, ["e"], "r")
    with pytest.raises(ValueError):
        a.propose("acme/app#7", {"owner": "mei"}, "r", ["e"] * 50, "r")
    with pytest.raises(ValueError):
        a.propose("acme/app#7", {"owner": "mei"}, "r", ["  "], "r")


def test_slash_commands_refused_and_mentions_defused():
    with pytest.raises(ValueError):
        prepare_comment("Looks done.\n/close")
    assert prepare_comment("cc @priya and @acme/core") == "cc @\u200bpriya and @\u200bacme/core"
    assert prepare_comment("email me at a@b.com") == "email me at a@b.com"
