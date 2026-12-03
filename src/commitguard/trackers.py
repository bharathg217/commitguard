"""Tracker adapters.

Agent-side adapters implement ``AgentTracker``: search, get, comment. That is the
whole interface. Reviewer-side adapters (``ReviewerTracker``) add ``apply`` and are
live in ``review.py``, which the MCP server never imports.

Backends:
* ``sqlite`` - a local demo tracker, for trying CommitGuard and for tests.
* ``github`` - real GitHub Issues. Issue ids look like ``owner/repo#123``.
"""

from __future__ import annotations

import json
import re
import sqlite3
import time
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timezone
from typing import Any, Protocol


class AgentTracker(Protocol):
    def search(self, query: str, status: str | None, limit: int) -> list[dict]: ...
    def get(self, issue_id: str) -> dict | None: ...
    def comment(self, issue_id: str, body: str, agent_id: str) -> dict: ...


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


# --------------------------------------------------------------------------- sqlite
class SqliteAgentTracker:
    def __init__(self, conn: sqlite3.Connection):
        self._conn = conn

    def search(self, query: str, status: str | None, limit: int) -> list[dict]:
        sql = "SELECT id, title, owner, due_date, status FROM issues WHERE visibility = 'public'"
        args: list[Any] = []
        if query:
            sql += " AND (title LIKE ? OR body LIKE ?)"
            args += [f"%{query}%", f"%{query}%"]
        if status:
            sql += " AND status = ?"
            args.append(status)
        return [dict(r) for r in self._conn.execute(sql + " ORDER BY id LIMIT ?", [*args, limit])]

    def get(self, issue_id: str) -> dict | None:
        row = self._conn.execute(
            "SELECT id, title, body, owner, due_date, status, updated_at FROM issues"
            " WHERE id = ? AND visibility = 'public'", (issue_id,)).fetchone()
        if row is None:
            return None
        issue = dict(row)
        issue["comments"] = [dict(c) for c in self._conn.execute(
            "SELECT author, body, created_at FROM comments WHERE issue_id = ? ORDER BY created_at", (issue_id,))]
        return issue

    def comment(self, issue_id: str, body: str, agent_id: str) -> dict:
        cid = f"c_{uuid.uuid4().hex[:10]}"
        self._conn.execute(
            "INSERT INTO comments (id, issue_id, author, body, created_at) VALUES (?, ?, ?, ?, ?)",
            (cid, issue_id, f"agent:{agent_id}", body, _now()))
        self._conn.commit()
        return {"comment_id": cid, "issue_id": issue_id}


# --------------------------------------------------------------------------- github
ISSUE_ID = re.compile(r"^(?P<owner>[A-Za-z0-9_.-]+)/(?P<repo>[A-Za-z0-9_.-]+)#(?P<num>\d+)$")


def parse_issue_id(issue_id: str) -> tuple[str, str, int]:
    m = ISSUE_ID.match(issue_id.strip())
    if not m:
        raise ValueError("GitHub issue ids look like owner/repo#123")
    return m["owner"], m["repo"], int(m["num"])


class GitHubHTTP:
    """Minimal GitHub REST client with an explicit allowlist of method + path.

    GitHub tokens cannot grant "comment" without also granting "edit assignees and
    state", so the agent-side guarantee is enforced here: any request outside the
    allowlist raises before it leaves the process. Handles rate limits by honoring
    Retry-After once.
    """

    def __init__(self, token: str, allow: list[tuple[str, re.Pattern]], base: str = "https://api.github.com"):
        if not token:
            raise ValueError("a GitHub token is required")
        self._token = token
        self._allow = allow
        self._base = base.rstrip("/")

    def _allowed(self, method: str, path: str) -> bool:
        return any(m == method and p.fullmatch(path) for m, p in self._allow)

    def request(self, method: str, path: str, body: dict | None = None) -> Any:
        bare = path.split("?", 1)[0]
        if not self._allowed(method, bare):
            raise PermissionError(f"CommitGuard blocks {method} {bare} for this client")
        data = json.dumps(body).encode() if body is not None else None
        for attempt in range(2):
            req = urllib.request.Request(self._base + path, data=data, method=method, headers={
                "Authorization": f"Bearer {self._token}",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
                "User-Agent": "commitguard",
                **({"Content-Type": "application/json"} if data else {}),
            })
            try:
                with urllib.request.urlopen(req, timeout=20) as resp:
                    return json.loads(resp.read() or b"null")
            except urllib.error.HTTPError as e:
                retry = e.headers.get("Retry-After")
                if e.code in (403, 429) and retry and attempt == 0:
                    time.sleep(min(int(retry), 30))
                    continue
                if e.code == 404:
                    return None
                raise RuntimeError(f"GitHub API {e.code} on {method} {bare}") from None
        raise RuntimeError("GitHub API rate limited; try again later")


_SEG = r"[A-Za-z0-9_.-]+"
AGENT_ALLOW = [
    ("GET", re.compile(rf"/repos/{_SEG}/{_SEG}/issues/\d+")),
    ("GET", re.compile(rf"/repos/{_SEG}/{_SEG}/issues/\d+/comments")),
    ("GET", re.compile(r"/search/issues")),
    ("POST", re.compile(rf"/repos/{_SEG}/{_SEG}/issues/\d+/comments")),
]


def _gh_issue(raw: dict, owner: str, repo: str) -> dict:
    labels = [l["name"] for l in raw.get("labels", [])]
    due = next((l[4:] for l in labels if l.startswith("due:")), None)
    status = next((l[7:] for l in labels if l.startswith("status:")), raw.get("state"))
    return {
        "id": f"{owner}/{repo}#{raw['number']}",
        "title": raw.get("title", ""),
        "owner": (raw.get("assignee") or {}).get("login"),
        "due_date": due,
        "status": status,
        "url": raw.get("html_url"),
    }


class GitHubAgentTracker:
    """Read and comment on issues in an allowlisted set of repositories."""

    def __init__(self, token: str, repos: list[str], http_cls=GitHubHTTP):
        self._repos = [r.strip() for r in repos if r.strip()]
        if not self._repos:
            raise ValueError("set COMMITGUARD_GITHUB_REPOS to the repositories the agent may use")
        self._http = http_cls(token, AGENT_ALLOW)

    def _check_repo(self, owner: str, repo: str) -> None:
        if f"{owner}/{repo}" not in self._repos:
            raise PermissionError(f"{owner}/{repo} is not in this server's repository allowlist")

    def search(self, query: str, status: str | None, limit: int) -> list[dict]:
        scope = " ".join(f"repo:{r}" for r in self._repos)
        state = ""
        if status in ("open", "closed"):
            state = f" state:{status}"
        elif status:
            state = f' label:"status:{status}"'
        q = urllib.request.quote(f"{query} {scope} is:issue{state}".strip())
        res = self._http.request("GET", f"/search/issues?q={q}&per_page={limit}") or {"items": []}
        out = []
        for item in res.get("items", [])[:limit]:
            owner, repo = item["repository_url"].rsplit("/", 2)[-2:]
            out.append(_gh_issue(item, owner, repo))
        return out

    def get(self, issue_id: str) -> dict | None:
        owner, repo, num = parse_issue_id(issue_id)
        self._check_repo(owner, repo)
        raw = self._http.request("GET", f"/repos/{owner}/{repo}/issues/{num}")
        if raw is None or "pull_request" in raw:
            return None
        issue = _gh_issue(raw, owner, repo)
        issue["body"] = raw.get("body") or ""
        comments = self._http.request("GET", f"/repos/{owner}/{repo}/issues/{num}/comments?per_page=50") or []
        issue["comments"] = [{"author": c["user"]["login"], "body": c["body"], "created_at": c["created_at"]}
                             for c in comments]
        return issue

    def comment(self, issue_id: str, body: str, agent_id: str) -> dict:
        owner, repo, num = parse_issue_id(issue_id)
        self._check_repo(owner, repo)
        res = self._http.request("POST", f"/repos/{owner}/{repo}/issues/{num}/comments",
                                 {"body": f"{body}\n\n<sub>Posted by agent `{agent_id}` via CommitGuard</sub>"})
        return {"comment_id": str(res.get("id")), "issue_id": issue_id, "url": res.get("html_url")}
