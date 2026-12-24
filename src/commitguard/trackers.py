"""Tracker adapters.

Agent-side adapters implement ``AgentTracker``: search, get, comment. That is the
whole interface. Reviewer-side adapters add ``apply`` and live in ``review.py``,
which the MCP server never imports.

Backends:
* ``sqlite`` - a local demo tracker, for trying CommitGuard and for tests.
* ``github`` - real GitHub Issues on github.com, GitHub Enterprise Cloud with data
  residency (``api.SUBDOMAIN.ghe.com``) or GitHub Enterprise Server (``HOST/api/v3``),
  chosen with ``COMMITGUARD_GITHUB_API_URL``. Issue ids look like ``owner/repo#123``.
"""

from __future__ import annotations

import hashlib
import http.client
import json
import re
import sqlite3
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Protocol

STATUSES = ("open", "in_progress", "blocked", "done", "closed")


PUBLIC = "public"
VISIBILITY_TTL_SECONDS = 300


class ApplyUncertain(RuntimeError):
    """A write may or may not have reached the tracker (timeout, connection drop, or a
    later step of a multi-step apply failed). The proposal must not go back to pending:
    it stays 'applying' until `commitguard reconcile` checks the tracker."""


class AgentTracker(Protocol):
    """``audience`` (optional) names who can read an issue: ``"public"``, or a label for a
    private place (a private repo, a Jira project). The leak guard uses it; a tracker
    without it is treated as public."""

    def search(self, query: str, status: str | None, limit: int) -> list[dict]: ...
    def get(self, issue_id: str) -> dict | None: ...
    def comment(self, issue_id: str, body: str, agent_id: str) -> dict: ...


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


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
            " WHERE id = ? AND visibility = 'public'", (issue_id.strip(),)).fetchone()
        if row is None:
            return None
        issue = dict(row)
        issue["comments"] = [dict(c) for c in self._conn.execute(
            "SELECT author, body, created_at FROM comments WHERE issue_id = ? ORDER BY created_at", (issue["id"],))]
        return issue

    def audience(self, issue_id: str) -> str:
        row = self._conn.execute("SELECT visibility FROM issues WHERE id = ?", (issue_id.strip(),)).fetchone()
        return PUBLIC if row is None or row[0] == "public" else f"local:{issue_id.strip()}"

    def comment(self, issue_id: str, body: str, agent_id: str) -> dict:
        cid = f"c_{uuid.uuid4().hex[:10]}"
        self._conn.execute(
            "INSERT INTO comments (id, issue_id, author, body, created_at) VALUES (?, ?, ?, ?, ?)",
            (cid, issue_id, f"agent:{agent_id}", body, _now()))
        self._conn.commit()
        return {"comment_id": cid, "issue_id": issue_id}


# --------------------------------------------------------------------------- github
# GitHub names: letters, digits, '-', '_', '.', never "." or ".." alone. ASCII only,
# so Unicode digits and look-alike letters can't create aliases of the same issue.
_NAME = r"(?!\.{1,2}(?:/|#|$))[A-Za-z0-9_.-]{1,100}"
ISSUE_ID = re.compile(rf"^(?P<owner>{_NAME})/(?P<repo>{_NAME})#(?P<num>[0-9]{{1,10}})$", re.ASCII)


def parse_issue_id(issue_id: str) -> tuple[str, str, int]:
    """Parse and canonicalize: lowercase owner/repo, integer number (#07 == #7)."""
    m = ISSUE_ID.match(issue_id.strip())
    if not m:
        raise ValueError("GitHub issue ids look like owner/repo#123")
    num = int(m["num"])
    if num < 1:
        raise ValueError("issue numbers start at 1")
    return m["owner"].lower(), m["repo"].lower(), num


def canonical_issue_id(issue_id: str) -> str:
    owner, repo, num = parse_issue_id(issue_id)
    return f"{owner}/{repo}#{num}"

DEFAULT_GITHUB_API = "https://api.github.com"
# A DNS name: lowercase letters, digits and hyphens per label, at least two labels.
_HOSTNAME = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$",
                       re.ASCII)
_URL_SAFE = re.compile(r"^[A-Za-z0-9.:/-]+$", re.ASCII)


@dataclass(frozen=True)
class GitHubSite:
    """Where the GitHub API is, and how CommitGuard names that place.

    ``kind`` is ``dotcom`` (github.com, including GitHub Enterprise Cloud on github.com),
    ``ghe.com`` (GitHub Enterprise Cloud with data residency) or ``ghes`` (GitHub
    Enterprise Server). ``host`` is the web host (``github.com``, ``acme.ghe.com``,
    ``ghes.corp`` or ``ghes.corp:8443``): it goes into leak-guard audiences and account
    names, so the same owner/repo on two hosts is never the same place or account."""

    api: str
    host: str
    kind: str

    @property
    def dotcom(self) -> bool:
        return self.kind == "dotcom"

    def principal(self, login: str) -> str:
        # github.com keeps the name older versions stored ("github:login"), so a proposal
        # filed before an upgrade still matches the same reviewer account.
        return f"github:{login}" if self.dotcom else f"github@{self.host}#{login}"


def parse_github_api_url(value: str | None) -> GitHubSite:
    """Validate COMMITGUARD_GITHUB_API_URL strictly. Accepted, and nothing else:

    * ``https://api.github.com`` (the default)
    * ``https://api.SUBDOMAIN.ghe.com`` (GitHub Enterprise Cloud with data residency)
    * ``https://HOST[:PORT]/api/v3`` (GitHub Enterprise Server)

    https only; no user name or password, query, fragment, percent-encoding, backslash or
    extra path; the host must be a DNS name (no IP literals). The token is sent to this
    URL, so a value that could mean two different hosts to two different parsers is refused."""
    raw = (value or "").strip() or DEFAULT_GITHUB_API
    if not _URL_SAFE.fullmatch(raw):
        raise ValueError("COMMITGUARD_GITHUB_API_URL may contain only letters, digits and . : / - "
                         "(no credentials, query, fragment, spaces or escapes)")
    parsed = urllib.parse.urlsplit(raw)
    if parsed.scheme != "https":
        raise ValueError("COMMITGUARD_GITHUB_API_URL must start with https://")
    if parsed.username is not None or parsed.password is not None or parsed.query or parsed.fragment:
        raise ValueError("COMMITGUARD_GITHUB_API_URL can't carry credentials, a query or a fragment")
    host = (parsed.hostname or "").lower()
    if not _HOSTNAME.fullmatch(host):
        raise ValueError("COMMITGUARD_GITHUB_API_URL needs a DNS host name (no IP addresses)")
    try:
        port = parsed.port
    except ValueError:
        raise ValueError("COMMITGUARD_GITHUB_API_URL has an invalid port") from None
    if parsed.netloc.lower() not in (host, f"{host}:{port}"):
        raise ValueError("COMMITGUARD_GITHUB_API_URL has an unexpected host part")
    if port is not None and not 1 <= port <= 65535:
        raise ValueError("COMMITGUARD_GITHUB_API_URL has an invalid port")
    netloc = host if port in (None, 443) else f"{host}:{port}"
    path = parsed.path.rstrip("/")
    if host == "api.github.com":
        if path or port not in (None, 443):
            raise ValueError("for github.com use exactly https://api.github.com")
        return GitHubSite(DEFAULT_GITHUB_API, "github.com", "dotcom")
    if host == "github.com" or host.endswith(".github.com") or host.endswith(".githubusercontent.com"):
        raise ValueError("for github.com use https://api.github.com")
    if host.endswith(".ghe.com"):
        m = re.fullmatch(r"api\.([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)\.ghe\.com", host)
        if not m or path or port not in (None, 443):
            raise ValueError("for GitHub Enterprise Cloud with data residency use https://api.SUBDOMAIN.ghe.com")
        return GitHubSite(f"https://{host}", f"{m[1]}.ghe.com", "ghe.com")
    if path != "/api/v3":
        raise ValueError("for GitHub Enterprise Server use https://HOST/api/v3")
    return GitHubSite(f"https://{netloc}/api/v3", netloc, "ghes")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse every redirect: the allowlist is checked on one URL, so we never follow
    GitHub to another path, repo or host (and never resend the token elsewhere)."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, f"redirect refused to {newurl}", headers, fp)


_OPENER = urllib.request.build_opener(_NoRedirect)


class GitHubHTTP:
    """Minimal GitHub REST client with an explicit allowlist of method + path.

    GitHub tokens cannot grant "comment" without also granting "edit assignees and
    state", so the agent-side guarantee is enforced here: a request outside the
    allowlist raises before it is sent, and redirects are never followed.
    Honors Retry-After once on rate limits.
    """

    def __init__(self, token: str, allow: list[tuple[str, re.Pattern]], base: str = DEFAULT_GITHUB_API):
        if not token:
            raise ValueError("a GitHub token is required")
        if not re.fullmatch(r"[\x21-\x7e]+", token):
            # Python's HTTP client quotes a bad header in its error, token included, and that
            # error would reach the agent and the run log. Never echo the value here either.
            raise ValueError("the GitHub token has unexpected characters (a line break or space around it?)")
        self._token = token
        self._allow = allow
        parsed = urllib.parse.urlsplit(base)
        loopback = parsed.hostname in ("127.0.0.1", "localhost", "::1")
        if parsed.scheme != "https" and not (parsed.scheme == "http" and loopback):
            raise ValueError("the GitHub API base must be https (plain http only for a local test server)")
        self._base = base.rstrip("/")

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
                "Authorization": f"Bearer {self._token}",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
                "User-Agent": "commitguard",
                **({"Content-Type": "application/json"} if data else {}),
            })
            try:
                with _OPENER.open(req, timeout=20) as resp:
                    return json.loads(resp.read() or b"null")
            except urllib.error.HTTPError as e:
                if 300 <= e.code < 400:
                    raise PermissionError(
                        f"GitHub redirected {method} {bare} (issue moved or repo renamed); not followed") from None
                if e.code >= 500 and method != "GET":
                    raise ApplyUncertain(f"GitHub API {e.code} on {method} {bare}; the write may have landed") from None
                retry = e.headers.get("Retry-After") if e.headers else None
                if e.code in (403, 429) and retry and attempt == 0:
                    time.sleep(min(int(retry), 30))
                    continue
                if e.code == 404:
                    return None
                raise RuntimeError(f"GitHub API {e.code} on {method} {bare}") from None
            except (urllib.error.URLError, TimeoutError, OSError) as e:
                if method == "GET":
                    raise RuntimeError(f"GitHub unreachable on {method} {bare}: {type(e).__name__}") from None
                raise ApplyUncertain(f"no answer from GitHub on {method} {bare}; the write may have landed") from None
            except (ValueError, http.client.HTTPException) as e:  # answered, but cut off or not JSON
                if method == "GET":
                    raise RuntimeError(f"unreadable answer from GitHub on GET {bare}: {type(e).__name__}") from None
                raise ApplyUncertain(f"unreadable answer from GitHub on {method} {bare}; "
                                     "the write may have landed") from None
        raise RuntimeError("GitHub API rate limited; try again later")


AGENT_ALLOW = [
    ("GET", re.compile(r"/user")),  # who the agent token belongs to, so it can never approve itself
    ("GET", re.compile(rf"/repos/{_NAME}/{_NAME}", re.ASCII)),
    ("GET", re.compile(rf"/repos/{_NAME}/{_NAME}/issues/[0-9]+", re.ASCII)),
    ("GET", re.compile(rf"/repos/{_NAME}/{_NAME}/issues/[0-9]+/comments", re.ASCII)),
    ("GET", re.compile(r"/search/issues")),
    ("POST", re.compile(rf"/repos/{_NAME}/{_NAME}/issues/[0-9]+/comments", re.ASCII)),
]

# GitHub search qualifiers an agent must not be able to inject: anything that changes
# scope (repo/org/user/...) or turns our AND into an OR.
_QUALIFIER = re.compile(r"(?i)(?:^|\s)-?[a-z_]+:\S*")
_BOOLEAN = re.compile(r"(?:^|\s)(?:OR|AND|NOT)(?=\s|$)")


def sanitize_search_text(query: str) -> str:
    q = query.replace('"', " ").replace("(", " ").replace(")", " ")
    q = _QUALIFIER.sub(" ", q)
    q = _BOOLEAN.sub(" ", q)
    return " ".join(q.split())[:200]


MAX_BACKTICK_RUN = 64  # far below cmark-gfm's 255-character fence-length limit


def inert_markdown(body: str, agent_id: str) -> str:
    """Agent text posted to GitHub as a code block it can't close: GitHub renders nothing
    inside (no links, images, HTML, mentions, autolinks or reference definitions), so a
    comment can't carry data out on view, ping anyone, or hide the footer. The fence is
    longer than any run of backticks in the text, which is what CommonMark requires to
    close it."""
    longest = max((len(r) for r in re.findall(r"`+", body)), default=0)
    if longest >= MAX_BACKTICK_RUN:
        # cmark-gfm (GitHub's parser) caps a fence's length at 255, so a long enough run could
        # close any fence. prepare_comment refuses these; this guards anything older.
        raise ValueError(f"comment has a run of {longest} backticks; at most {MAX_BACKTICK_RUN - 1} are allowed")
    fence = "`" * max(3, longest + 1)
    name = re.sub(r"[^A-Za-z0-9._()\- ]", "", agent_id)[:80]
    return f"{fence}text\n{body}\n{fence}\n\n<sub>Posted by agent `{name}` via CommitGuard</sub>"


def fingerprint(*parts: Any) -> str:
    """A short hash of the raw tracker state that matters for approval. Normalized fields
    can hide a real change (a closed issue whose status label still says in_progress,
    a swapped co-assignee, a different Jira status in the same category), so approval
    compares this raw fingerprint too."""
    return hashlib.sha256(json.dumps(parts, sort_keys=True, default=str).encode()).hexdigest()[:16]


def principal_realm(principal: str) -> str:
    """Which tracker account system a principal belongs to: ``github`` (github.com),
    ``github@HOST`` (GHES or GHE.com), ``jira`` (Jira Cloud) or ``jira@SITE`` (Jira Data
    Center). Accounts on two realms are never the same account, and a reviewer for one
    realm must never apply a proposal an agent filed against another."""
    if principal.startswith(("github@", "jira@")):
        return principal.split("#", 1)[0]
    return principal.split(":", 1)[0]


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
        "fingerprint": fingerprint(raw.get("state"), raw.get("title"), sorted(labels),
                                   sorted(a.get("login", "") for a in raw.get("assignees") or [])),
    }


_LOGIN = re.compile(r"[a-z0-9](?:[a-z0-9_.-]{0,99})", re.ASCII)  # incl. GHES/EMU logins like jo_acme


def _repo_allowlist(repos: list[str]) -> set[str]:
    allowed = {r.strip().lower() for r in repos if r.strip()}
    if not allowed:
        raise ValueError("set COMMITGUARD_GITHUB_REPOS to the repositories the agent may use")
    for r in allowed:
        if not re.fullmatch(rf"{_NAME}/{_NAME}", r, re.ASCII):
            raise ValueError(f"invalid repository in allowlist: {r}")
    return allowed


class GitHubAgentTracker:
    """Read and comment on issues in an allowlisted set of repositories."""

    def __init__(self, token: str, repos: list[str], http_cls=GitHubHTTP, api_url: str | None = None):
        self._repos = _repo_allowlist(repos)
        self._site = parse_github_api_url(api_url)
        self._http = http_cls(token, AGENT_ALLOW, base=self._site.api)
        self._visibility: dict[str, tuple[float, str]] = {}

    def repo_audience(self, owner: str, repo: str, fresh: bool = False) -> str:
        """``public`` only when github.com says the repo is public; anything else, including
        an error or no answer, counts as private (fail closed). Labels name the host, so
        acme/app on github.com and on a GitHub Enterprise Server are different places.

        On GitHub Enterprise Server and GHE.com, a "public" repository is visible to the
        instance's users, not to the internet, so it is the instance's own audience
        (``github:HOST``), never ``public``: what an agent read there is held before it
        can be posted on github.com.

        ``fresh`` skips the cache. Reads use it, after the content is fetched: a repository
        made private a moment ago must not count as public for what was just read there."""
        name = f"{owner}/{repo}".lower()
        cached = self._visibility.get(name)
        if not fresh and cached and time.monotonic() - cached[0] < VISIBILITY_TTL_SECONDS:
            return cached[1]
        try:
            meta = self._http.request("GET", f"/repos/{owner}/{repo}") or {}
        except (RuntimeError, PermissionError):
            meta = {}
        public = meta.get("private") is False and meta.get("visibility", "public") == "public"
        if public:
            label = PUBLIC if self._site.dotcom else f"github:{self._site.host}"
        else:
            label = f"github:{self._site.host}/{name}"
        self._visibility[name] = (time.monotonic(), label)
        return label

    def audience(self, issue_id: str) -> str:
        owner, repo, _ = parse_issue_id(issue_id)
        self._check_repo(owner, repo)
        return self.repo_audience(owner, repo)

    def principal(self) -> str | None:
        """Canonical identity of this tracker's token, e.g. github:octocat (cached)."""
        if getattr(self, "_principal", None) is None:  # a failed lookup is retried, never cached
            try:
                me = self._http.request("GET", "/user") or {}
            except (RuntimeError, PermissionError):
                me = {}
            login = str(me.get("login") or "").lower()
            self._principal = self._site.principal(login) if _LOGIN.fullmatch(login) else None
        return self._principal

    def _check_repo(self, owner: str, repo: str) -> None:
        if f"{owner}/{repo}".lower() not in self._repos:
            raise PermissionError(f"{owner}/{repo} is not in this server's repository allowlist")

    def search_audiences(self, query: str) -> list[str]:
        """Who a text search could have read from. GitHub matches the words against the title,
        body and comments of every allowlisted repository, so even an empty result tells the
        agent something about each one (no issue there mentions them). A text search counts as
        a read of every allowlisted repository that isn't public."""
        if not sanitize_search_text(query):
            return []
        audiences = []
        for r in sorted(self._repos):
            owner, name = r.split("/", 1)
            audiences.append(self.repo_audience(owner, name))
        return [a for a in audiences if a != PUBLIC]

    def search(self, query: str, status: str | None, limit: int) -> list[dict]:
        if status is not None and status not in STATUSES:
            raise ValueError(f"status must be one of {list(STATUSES)}")
        text = sanitize_search_text(query)
        scope = " ".join(f"repo:{r}" for r in sorted(self._repos))
        state = ""
        if status in ("open", "closed"):
            state = f" state:{status}"
        elif status:
            state = f" label:status:{status}"
        q = urllib.parse.quote(f"{text} {scope} is:issue{state}".strip())
        res = self._http.request("GET", f"/search/issues?q={q}&per_page={limit}") or {"items": []}
        out = []
        seen: dict[str, str] = {}  # each repository's visibility, checked once, after the search
        for item in res.get("items", []):
            owner, repo = (s.lower() for s in item.get("repository_url", "").rsplit("/", 2)[-2:])
            if f"{owner}/{repo}" not in self._repos or "pull_request" in item:
                continue  # never return anything outside the allowlist, whatever the API sent
            if f"{owner}/{repo}" not in seen:
                seen[f"{owner}/{repo}"] = self.repo_audience(owner, repo, fresh=True)
            out.append({**_gh_issue(item, owner, repo), "read_audiences": [seen[f"{owner}/{repo}"]]})
            if len(out) >= limit:
                break
        return out

    def get(self, issue_id: str) -> dict | None:
        owner, repo, num = parse_issue_id(issue_id)
        self._check_repo(owner, repo)
        raw = self._http.request("GET", f"/repos/{owner}/{repo}/issues/{num}")
        if raw is None or "pull_request" in raw:
            return None
        issue = _gh_issue(raw, owner, repo)
        issue["body"] = raw.get("body") or ""
        total = int(raw.get("comments") or 0)
        # Fetch the newest comments: they matter most for status questions.
        page = max(1, -(-total // 100))
        comments = self._http.request(
            "GET", f"/repos/{owner}/{repo}/issues/{num}/comments?per_page=100&page={page}") or []
        issue["comments"] = [{"author": c["user"]["login"], "body": c["body"], "created_at": c["created_at"]}
                             for c in comments]
        if total > len(comments):
            issue["comments_note"] = f"showing the newest {len(comments)} of {total} comments"
        # Who could read this, asked after reading it: never a cached "public" for private text.
        issue["read_audiences"] = [self.repo_audience(owner, repo, fresh=True)]
        return issue

    def comment(self, issue_id: str, body: str, agent_id: str) -> dict:
        owner, repo, num = parse_issue_id(issue_id)
        self._check_repo(owner, repo)
        res = self._http.request("POST", f"/repos/{owner}/{repo}/issues/{num}/comments",
                                 {"body": inert_markdown(body, agent_id)})
        if not res or "id" not in res:
            raise RuntimeError("GitHub did not confirm the comment")
        return {"comment_id": str(res["id"]), "issue_id": f"{owner}/{repo}#{num}", "url": res.get("html_url")}
