"""Jira Cloud agent-side adapter: read, search and comment. Nothing else.

Issue ids are Jira keys (``ENG-42``). The agent token's power is cut down here, in
CommitGuard, not by Jira: every request is checked against a fixed method + path
allowlist before it is sent, redirects are never followed, and search is always
scoped to the allowlisted projects however the agent phrases its query.

Owner values are Jira Cloud account ids (Jira Cloud has no usernames); the display
name is returned alongside as ``owner_name`` for people to read.
"""

from __future__ import annotations

import base64
import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from .trackers import PUBLIC, STATUSES, ApplyUncertain, _NoRedirect, fingerprint

JIRA_KEY = re.compile(r"^(?P<project>[A-Z][A-Z0-9_]{0,9})-(?P<num>[1-9][0-9]{0,9})$", re.ASCII)
_PROJECT = re.compile(r"^[A-Z][A-Z0-9_]{0,9}$", re.ASCII)
_KEY_PATH = r"[A-Z][A-Z0-9_]{0,9}-[1-9][0-9]{0,9}"
_API = "/rest/api/3"

JIRA_AGENT_ALLOW = [
    ("GET", re.compile(rf"{_API}/issue/{_KEY_PATH}", re.ASCII)),
    ("GET", re.compile(rf"{_API}/issue/{_KEY_PATH}/comment", re.ASCII)),
    ("GET", re.compile(rf"{_API}/search/jql")),
    ("GET", re.compile(rf"{_API}/myself")),  # the agent token's identity, so it can never approve itself
    ("POST", re.compile(rf"{_API}/issue/{_KEY_PATH}/comment", re.ASCII)),
]

_OPENER = urllib.request.build_opener(_NoRedirect)


def is_jira_key(issue_id: str) -> bool:
    return bool(JIRA_KEY.match(issue_id.strip().upper()))


def parse_jira_key(issue_id: str) -> tuple[str, int]:
    m = JIRA_KEY.match(issue_id.strip().upper())
    if not m:
        raise ValueError("Jira issue ids look like ENG-123")
    return m["project"], int(m["num"])


class JiraHTTP:
    """Minimal Jira Cloud REST client with an explicit method + path allowlist."""

    def __init__(self, base: str, email: str, token: str, allow: list[tuple[str, re.Pattern]]):
        if not email or not token:
            raise ValueError("a Jira account email and API token are required")
        parsed = urllib.parse.urlsplit(base or "")
        loopback = parsed.hostname in ("127.0.0.1", "localhost", "::1")
        if parsed.scheme != "https" and not (parsed.scheme == "http" and loopback):
            raise ValueError("the Jira site URL must be https (plain http only for a local test server)")
        if parsed.path not in ("", "/") or parsed.query or parsed.fragment or parsed.username:
            raise ValueError("the Jira site URL must be just the site, e.g. https://acme.atlassian.net")
        self._base = f"{parsed.scheme}://{parsed.netloc}"
        self._auth = "Basic " + base64.b64encode(f"{email}:{token}".encode()).decode()
        self._allow = allow

    def _allowed(self, method: str, path: str) -> bool:
        return any(m == method and p.fullmatch(path) for m, p in self._allow)

    def request(self, method: str, path: str, body: dict | None = None) -> Any:
        bare = path.split("?", 1)[0]
        if not self._allowed(method, bare):
            raise PermissionError(f"CommitGuard blocks {method} {bare} for this client")
        data = json.dumps(body).encode() if body is not None else None
        for attempt in range(2):
            req = urllib.request.Request(self._base + path,  # noqa: S310 - scheme checked in __init__
                                          data=data, method=method, headers={
                "Authorization": self._auth,
                "Accept": "application/json",
                "User-Agent": "commitguard",
                **({"Content-Type": "application/json"} if data else {}),
            })
            try:
                with _OPENER.open(req, timeout=20) as resp:
                    return json.loads(resp.read() or b"null")
            except urllib.error.HTTPError as e:
                if 300 <= e.code < 400:
                    raise PermissionError(f"Jira redirected {method} {bare} (issue moved?); not followed") from None
                if e.code >= 500 and method != "GET":
                    raise ApplyUncertain(f"Jira API {e.code} on {method} {bare}; the write may have landed") from None
                retry = e.headers.get("Retry-After") if e.headers else None
                if e.code == 429 and retry and attempt == 0:
                    time.sleep(min(int(retry), 30))
                    continue
                if e.code == 404:
                    return None
                raise RuntimeError(f"Jira API {e.code} on {method} {bare}") from None
            except (urllib.error.URLError, TimeoutError, OSError) as e:
                if method == "GET":
                    raise RuntimeError(f"Jira unreachable on {method} {bare}: {type(e).__name__}") from None
                raise ApplyUncertain(f"no answer from Jira on {method} {bare}; the write may have landed") from None
        raise RuntimeError("Jira API rate limited; try again later")


# JQL text search: keep words only. Quotes, backslashes and JQL/Lucene operators are
# dropped, so agent text can never close the string and add its own clauses.
_JQL_UNSAFE = re.compile(r"[^\w\s.-]", re.UNICODE)


def sanitize_jql_text(query: str) -> str:
    q = _JQL_UNSAFE.sub(" ", query)
    q = re.sub(r"(?:^|\s)(?:OR|AND|NOT)(?=\s|$)", " ", q)
    return " ".join(q.split())[:200]


_CATEGORY_TO_STATUS = {"new": "open", "indeterminate": "in_progress", "done": "done"}
_STATUS_JQL = {
    "open": 'statusCategory = "To Do"',
    "in_progress": 'statusCategory = "In Progress"',
    "blocked": 'status = "Blocked"',
    "done": 'statusCategory = "Done"',
    "closed": 'statusCategory = "Done"',
}


def jira_status(status: dict | None) -> str | None:
    """Map a Jira status to CommitGuard's: a status named like ours wins, else its category."""
    if not status:
        return None
    name = str(status.get("name", "")).strip().lower().replace(" ", "_").replace("-", "_")
    if name in STATUSES:
        return name
    return _CATEGORY_TO_STATUS.get((status.get("statusCategory") or {}).get("key", ""), name or None)


def adf_text(node: Any) -> str:
    """Flatten Atlassian Document Format to plain text (descriptions and comments)."""
    if isinstance(node, str):
        return node
    if not isinstance(node, dict):
        return ""
    if node.get("type") == "text":
        return str(node.get("text", ""))
    if node.get("type") == "mention":
        return str((node.get("attrs") or {}).get("text", ""))
    inner = "".join(adf_text(c) for c in node.get("content") or [])
    return inner + ("\n" if node.get("type") in ("paragraph", "heading", "listItem", "codeBlock") else "")


def adf_doc(*paragraphs: str) -> dict:
    """Plain text as ADF. Text nodes are literal: no markup, links or mentions are created."""
    return {"type": "doc", "version": 1, "content": [
        {"type": "paragraph", "content": [{"type": "text", "text": p}]} for p in paragraphs if p]}


def adf_agent_comment(body: str, footer: str) -> dict:
    """Agent text as an ADF code block (Jira renders it as code: no smart links or
    linkified keys), then a plain footer."""
    return {"type": "doc", "version": 1, "content": [
        {"type": "codeBlock", "content": [{"type": "text", "text": body}]},
        {"type": "paragraph", "content": [{"type": "text", "text": footer}]}]}


_FIELDS = "summary,assignee,duedate,status,project,security"


def _jira_issue(raw: dict, site: str) -> dict:
    f = raw.get("fields") or {}
    assignee = f.get("assignee") or {}
    project = parse_jira_key(raw["key"])[0]
    host = urllib.parse.urlsplit(site).hostname
    label = f"jira:{host}/{project}"
    security = (f.get("security") or {}).get("id")
    if security:
        label += f"#security={security}"  # an issue security level narrows who can read it
    service_desk = (f.get("project") or {}).get("projectTypeKey") == "service_desk"
    return {
        "id": raw["key"],
        "title": f.get("summary", ""),
        "owner": assignee.get("accountId"),
        "owner_name": assignee.get("displayName"),
        "due_date": f.get("duedate"),
        "status": jira_status(f.get("status")),
        "url": f"{site}/browse/{raw['key']}",
        "fingerprint": fingerprint((f.get("status") or {}).get("id"), assignee.get("accountId"),
                                   f.get("duedate"), f.get("summary"), security),
        "read_audiences": [label],
        # Comments added through the REST API on a service-management project can be
        # visible to the customer, so treat that target as public.
        "comment_audience": PUBLIC if service_desk else label,
    }


class JiraAgentTracker:
    """Read and comment on issues in an allowlisted set of Jira projects."""

    def __init__(self, base: str, email: str, token: str, projects: list[str], http_cls=JiraHTTP):
        self._projects = {p.strip().upper() for p in projects if p.strip()}
        if not self._projects:
            raise ValueError("set COMMITGUARD_JIRA_PROJECTS to the project keys the agent may use")
        for p in self._projects:
            if not _PROJECT.fullmatch(p):
                raise ValueError(f"invalid Jira project key in allowlist: {p}")
        self._http = http_cls(base, email, token, JIRA_AGENT_ALLOW)
        self._site = self._http._base

    def _check(self, issue_id: str) -> str:
        project, num = parse_jira_key(issue_id)
        if project not in self._projects:
            raise PermissionError(f"Jira project {project} is not in this server's project allowlist")
        return f"{project}-{num}"

    def audience(self, issue_id: str) -> str:
        """Jira projects are never treated as public: who can read one is set in Jira.
        (Issues carry a finer label, with any security level, in read_audiences.)"""
        project, _ = parse_jira_key(self._check(issue_id))
        return f"jira:{urllib.parse.urlsplit(self._site).hostname}/{project}"

    def principal(self) -> str | None:
        if getattr(self, "_principal", None) is None:  # a failed lookup is retried, never cached
            try:
                me = self._http.request("GET", f"{_API}/myself") or {}
            except (RuntimeError, PermissionError):
                me = {}
            self._principal = f"jira:{me['accountId']}" if me.get("accountId") else None
        return self._principal

    def search(self, query: str, status: str | None, limit: int) -> list[dict]:
        if status is not None and status not in STATUSES:
            raise ValueError(f"status must be one of {list(STATUSES)}")
        clauses = ["project in (" + ", ".join(sorted(self._projects)) + ")"]
        text = sanitize_jql_text(query)
        if text:
            clauses.append(f'text ~ "{text}"')
        if status:
            clauses.append(_STATUS_JQL[status])
        jql = " AND ".join(clauses) + " ORDER BY updated DESC"
        qs = urllib.parse.urlencode({"jql": jql, "maxResults": limit, "fields": _FIELDS})
        res = self._http.request("GET", f"{_API}/search/jql?{qs}") or {"issues": []}
        out = []
        for raw in res.get("issues", []):
            key = str(raw.get("key", ""))
            if not is_jira_key(key) or parse_jira_key(key)[0] not in self._projects:
                continue  # never return anything outside the allowlist, whatever the API sent
            out.append(_jira_issue(raw, self._site))
            if len(out) >= limit:
                break
        return out

    def get(self, issue_id: str) -> dict | None:
        key = self._check(issue_id)
        raw = self._http.request("GET", f"{_API}/issue/{key}?fields={_FIELDS},description")
        if raw is None or raw.get("key") != key:
            return None  # a moved issue answers under its new key: treat as not found
        issue = _jira_issue(raw, self._site)
        issue["body"] = adf_text((raw.get("fields") or {}).get("description")).strip()
        res = self._http.request("GET", f"{_API}/issue/{key}/comment?orderBy=-created&maxResults=50") or {}
        comments = list(reversed(res.get("comments", [])))
        if any(c.get("visibility") or c.get("jsdPublic") is False for c in comments):
            # Restricted (role/group) or internal service-desk comments: narrower still.
            issue["read_audiences"] = issue["read_audiences"] + [issue["read_audiences"][0] + "#restricted"]
        issue["comments"] = [{"author": (c.get("author") or {}).get("displayName"),
                              "author_id": (c.get("author") or {}).get("accountId"),
                              "body": adf_text(c.get("body")).strip(), "created_at": c.get("created")}
                             for c in comments]
        total = int(res.get("total") or len(comments))
        if total > len(comments):
            issue["comments_note"] = f"showing the newest {len(comments)} of {total} comments"
        return issue

    def comment(self, issue_id: str, body: str, agent_id: str) -> dict:
        key = self._check(issue_id)
        res = self._http.request("POST", f"{_API}/issue/{key}/comment",
                                 {"body": adf_agent_comment(body, f"Posted by agent {agent_id} via CommitGuard")})
        if not res or "id" not in res:
            raise RuntimeError("Jira did not confirm the comment")
        return {"comment_id": str(res["id"]), "issue_id": key, "url": f"{self._site}/browse/{key}"}


class RoutedAgentTracker:
    """GitHub and Jira behind one server: ids route by shape (owner/repo#1 vs ENG-1)."""

    def __init__(self, github=None, jira=None):
        if github is None and jira is None:
            raise ValueError("configure at least one tracker")
        self._github = github
        self._jira = jira

    def _pick(self, issue_id: str):
        if is_jira_key(issue_id):
            if self._jira is None:
                raise PermissionError("Jira is not configured on this server")
            return self._jira
        if self._github is None:
            raise PermissionError("GitHub is not configured on this server")
        return self._github

    def search(self, query: str, status: str | None, limit: int) -> list[dict]:
        trackers = [t for t in (self._github, self._jira) if t is not None]
        out: list[dict] = []
        for t in trackers:
            out += t.search(query, status, limit)
        return out[:limit]

    def get(self, issue_id: str) -> dict | None:
        return self._pick(issue_id).get(issue_id)

    def audience(self, issue_id: str) -> str:
        return self._pick(issue_id).audience(issue_id)

    def principal(self) -> str | None:
        found = [t.principal() for t in (self._github, self._jira) if t is not None]
        if any(p is None for p in found):  # all identities known, or none: never a partial set
            return None
        return ",".join(sorted(p for p in found if p)) or None

    def comment(self, issue_id: str, body: str, agent_id: str) -> dict:
        return self._pick(issue_id).comment(issue_id, body, agent_id)
