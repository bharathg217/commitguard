"""Jira agent-side adapter (Jira Cloud and Jira Data Center): read, search and comment.
Nothing else.

Issue ids are Jira keys (``ENG-42``). The agent token's power is cut down here, in
CommitGuard, not by Jira: every request is checked against a fixed method + path
allowlist before it is sent, redirects are never followed, and search is always
scoped to the allowlisted projects however the agent phrases its query.

Two flavors, chosen with ``COMMITGUARD_JIRA_FLAVOR`` (never detected from the server):

* ``cloud`` (default): REST v3, ``/search/jql``, comments in ADF, accounts by accountId,
  email + API token. Owner values are account ids (Jira Cloud has no usernames).
* ``datacenter``: Jira Data Center / Server, REST v2, ``/search``, comments as wiki markup
  (agent text inside a ``{noformat}`` block it can't close), accounts by user name (owner)
  and user key (identity), a personal access token sent as a Bearer token.

The display name is returned alongside as ``owner_name`` for people to read.
"""

from __future__ import annotations

import base64
import http.client
import json
import re
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from .trackers import _HOSTNAME, PUBLIC, STATUSES, ApplyUncertain, _NoRedirect, fingerprint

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

_DC_API = "/rest/api/2"
CLOUD, DATACENTER = "cloud", "datacenter"
FLAVORS = (CLOUD, DATACENTER)

JIRA_DC_AGENT_ALLOW = [
    ("GET", re.compile(rf"{_DC_API}/issue/{_KEY_PATH}", re.ASCII)),
    ("GET", re.compile(rf"{_DC_API}/issue/{_KEY_PATH}/comment", re.ASCII)),
    ("GET", re.compile(rf"{_DC_API}/search")),
    ("GET", re.compile(rf"{_DC_API}/myself")),  # the agent token's identity, so it can never approve itself
    ("POST", re.compile(rf"{_DC_API}/issue/{_KEY_PATH}/comment", re.ASCII)),
]


def jira_flavor(value: str | None) -> str:
    """COMMITGUARD_JIRA_FLAVOR: ``cloud`` (default) or ``datacenter`` (also for Jira Server).

    Explicit on purpose. The flavor decides how the token is sent and how agent text is
    made inert, so it must not depend on what the server says about itself
    (``/serverInfo``): a proxy or a misdirected site URL could answer anything."""
    flavor = (value or CLOUD).strip().lower()
    if flavor == "server":
        flavor = DATACENTER
    if flavor not in FLAVORS:
        raise ValueError("COMMITGUARD_JIRA_FLAVOR must be cloud or datacenter")
    return flavor


_CONTEXT_PATH = re.compile(r"(?:/[A-Za-z0-9_~-][A-Za-z0-9._~-]{0,63}){0,4}", re.ASCII)


def _dc_site(base: str) -> str:
    """A Jira Data Center site: https, a DNS host, an optional port and an optional context
    path (``https://jira.corp/jira``). Nothing else: no credentials, query, fragment,
    percent-encoding or dot segments."""
    raw = (base or "").strip()
    if not re.fullmatch(r"[A-Za-z0-9.:/_~-]+", raw, re.ASCII):
        raise ValueError("the Jira Data Center URL may contain only letters, digits and . : / _ ~ - "
                         "(no credentials, query, fragment, spaces or escapes)")
    parsed = urllib.parse.urlsplit(raw)
    if parsed.scheme != "https":
        raise ValueError("the Jira Data Center URL must be https")
    host = (parsed.hostname or "").lower()
    if not _HOSTNAME.fullmatch(host):
        raise ValueError("the Jira Data Center URL needs a DNS host name")
    try:
        port = parsed.port
    except ValueError:
        raise ValueError("the Jira Data Center URL has an invalid port") from None
    if parsed.netloc.lower() not in (host, f"{host}:{port}") or (port is not None and not 1 <= port <= 65535):
        raise ValueError("the Jira Data Center URL has an unexpected host part")
    if host.endswith((".atlassian.net", ".jira.com", ".jira-dev.com")):
        raise ValueError("that is a Jira Cloud site: set COMMITGUARD_JIRA_FLAVOR=cloud")
    path = parsed.path.rstrip("/")
    if not _CONTEXT_PATH.fullmatch(path) or "/rest" in path.lower():
        raise ValueError("the Jira Data Center URL may have a context path like /jira, and nothing more")
    netloc = host if port in (None, 443) else f"{host}:{port}"
    return f"https://{netloc}{path}"

_OPENER = urllib.request.build_opener(_NoRedirect)


def is_jira_key(issue_id: str) -> bool:
    return bool(JIRA_KEY.match(issue_id.strip().upper()))


def parse_jira_key(issue_id: str) -> tuple[str, int]:
    m = JIRA_KEY.match(issue_id.strip().upper())
    if not m:
        raise ValueError("Jira issue ids look like ENG-123")
    return m["project"], int(m["num"])


class JiraHTTP:
    """Minimal Jira REST client with an explicit method + path allowlist.

    Cloud: email + API token (Basic). Data Center: a personal access token (Bearer;
    Jira 8.14 and later), and the site may have a context path."""

    def __init__(self, base: str, email: str, token: str, allow: list[tuple[str, re.Pattern]],
                 flavor: str = CLOUD):
        if flavor == DATACENTER:
            if not token:
                raise ValueError("a Jira Data Center personal access token is required")
            if not re.fullmatch(r"[\x21-\x7e]+", token):
                raise ValueError("the Jira personal access token has unexpected characters")
            self._base = _dc_site(base)
            self._auth = f"Bearer {token}"
            self._allow = allow
            return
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
            except (ValueError, http.client.HTTPException) as e:  # answered, but cut off or not JSON
                if method == "GET":
                    raise RuntimeError(f"unreadable answer from Jira on GET {bare}: {type(e).__name__}") from None
                raise ApplyUncertain(f"unreadable answer from Jira on {method} {bare}; "
                                     "the write may have landed") from None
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


# Jira wiki markup (Data Center comments). Agent text goes inside a {noformat} block,
# which Jira shows as literal text: no macros ({html}, {iframe}...), links, images or
# formatting. The block ends at the first "{noformat}", so agent text may not contain the
# macro name at all (any case, with or without parameters). Mentions are found in the raw
# text even inside {noformat} (Atlassian JRASERVER-28146, closed Won't Fix), so "[~" is
# refused too.
_NOFORMAT = re.compile(r"\{\s*noformat", re.IGNORECASE)
_WIKI_MENTION = re.compile(r"\[\s*~")


def check_wiki_comment(body: str) -> None:
    """Refuse agent text that could leave a {noformat} block or ping someone on Jira Data
    Center. Checked on the text as written and with compatibility forms folded (NFKC), and
    with invisible characters removed."""
    folded = unicodedata.normalize("NFKC", body)
    for text in (body, folded, "".join(c for c in folded if unicodedata.category(c) not in ("Mn", "Cf"))):
        if _NOFORMAT.search(text):
            raise ValueError("comments to Jira Data Center can't contain '{noformat'; rephrase it")
        if _WIKI_MENTION.search(text):
            raise ValueError("comments to Jira Data Center can't contain '[~' (a user mention); rephrase it")


def wiki_footer(text: str) -> str:
    """Footer text outside the {noformat} block: letters, digits and plain punctuation only,
    so a reviewer's display name can't add markup, links or mentions."""
    return re.sub(r"[^A-Za-z0-9._() ,-]", "", text)[:160].strip()


def wiki_agent_comment(body: str, footer: str) -> str:
    check_wiki_comment(body)  # prepare_comment-level refusal also happens earlier, in the client
    return "{noformat}\n" + body + "\n{noformat}\n" + wiki_footer(footer)


_FIELDS = "summary,assignee,duedate,status,project,security"
# User names and keys as CommitGuard accepts them from Jira Data Center: no separators
# that would let one value read as two (",", "#", ":") and no spaces.
_DC_USER = re.compile(r"[A-Za-z0-9][A-Za-z0-9._@+-]{0,254}", re.ASCII)


def _jira_issue(raw: dict, site: str, label_site: str | None = None, dc: bool = False) -> dict:
    f = raw.get("fields") or {}
    assignee = f.get("assignee") or {}
    project = parse_jira_key(raw["key"])[0]
    host = label_site or urllib.parse.urlsplit(site).hostname
    label = f"jira:{host}/{project}"
    security = (f.get("security") or {}).get("id")
    if security:
        label += f"#security={security}"  # an issue security level narrows who can read it
    project_type = (f.get("project") or {}).get("projectTypeKey")
    service_desk = project_type == "service_desk"
    if dc and not project_type:
        service_desk = True  # can't tell whether customers see comments here: assume they do
    owner = assignee.get("name") if dc else assignee.get("accountId")
    owner_id = (assignee.get("key") or assignee.get("name")) if dc else assignee.get("accountId")
    return {
        "id": raw["key"],
        "title": f.get("summary", ""),
        "owner": owner,
        "owner_name": assignee.get("displayName"),
        "due_date": f.get("duedate"),
        "status": jira_status(f.get("status")),
        "url": f"{site}/browse/{raw['key']}",
        "fingerprint": fingerprint((f.get("status") or {}).get("id"), owner_id,
                                   f.get("duedate"), f.get("summary"), security),
        "read_audiences": [label],
        # Comments added through the REST API on a service-management project can be
        # visible to the customer, so treat that target as public.
        "comment_audience": PUBLIC if service_desk else label,
    }


class JiraAgentTracker:
    """Read and comment on issues in an allowlisted set of Jira projects."""

    def __init__(self, base: str, email: str, token: str, projects: list[str], http_cls=JiraHTTP,
                 flavor: str = CLOUD):
        self._projects = {p.strip().upper() for p in projects if p.strip()}
        if not self._projects:
            raise ValueError("set COMMITGUARD_JIRA_PROJECTS to the project keys the agent may use")
        for p in self._projects:
            if not _PROJECT.fullmatch(p):
                raise ValueError(f"invalid Jira project key in allowlist: {p}")
        self._flavor = jira_flavor(flavor)
        self._dc = self._flavor == DATACENTER
        self._api = _DC_API if self._dc else _API
        self._http = self._make_http(http_cls, base, email, token,
                                     JIRA_DC_AGENT_ALLOW if self._dc else JIRA_AGENT_ALLOW)
        self._site = self._http._base
        parsed = urllib.parse.urlsplit(self._site)
        # Data Center: the label names host, port and context path, so two Jira sites on one
        # host are two places. Cloud keeps the bare host name it always used.
        self._label_site = f"{parsed.netloc}{parsed.path}" if self._dc else parsed.hostname

    def _make_http(self, http_cls, base: str, email: str, token: str, allow):
        if self._dc:
            return http_cls(base, email, token, allow, flavor=DATACENTER)
        return http_cls(base, email, token, allow)

    def _check(self, issue_id: str) -> str:
        project, num = parse_jira_key(issue_id)
        if project not in self._projects:
            raise PermissionError(f"Jira project {project} is not in this server's project allowlist")
        return f"{project}-{num}"

    def audience(self, issue_id: str) -> str:
        """Jira projects are never treated as public: who can read one is set in Jira.
        (Issues carry a finer label, with any security level, in read_audiences.)"""
        project, _ = parse_jira_key(self._check(issue_id))
        return f"jira:{self._label_site}/{project}"

    def _principal_of(self, me: dict) -> str | None:
        if not self._dc:
            return f"jira:{me['accountId']}" if me.get("accountId") else None
        # The user key never changes when a user is renamed; older sites may only give a name.
        ident = str(me.get("key") or me.get("name") or "")
        return f"jira@{self._label_site}#{ident.lower()}" if _DC_USER.fullmatch(ident) else None

    def principal(self) -> str | None:
        if getattr(self, "_principal", None) is None:  # a failed lookup is retried, never cached
            try:
                me = self._http.request("GET", f"{self._api}/myself") or {}
            except (RuntimeError, PermissionError):
                me = {}
            self._principal = self._principal_of(me)
        return self._principal

    def check_comment(self, issue_id: str, body: str) -> None:
        """Tracker-specific refusals, before anything is posted or held."""
        if self._dc:
            check_wiki_comment(body)

    def _issue(self, raw: dict) -> dict:
        return _jira_issue(raw, self._site, self._label_site, self._dc)

    def search_audiences(self, query: str) -> list[str]:
        """Who a text search could have read from. JQL ``text ~`` also matches comments,
        including comments restricted to a role or group, so whether an issue comes back (or
        nothing does) can reveal restricted text the result never shows. A text search counts
        as a restricted read of every project it covered."""
        if not sanitize_jql_text(query):
            return []
        return [f"jira:{self._label_site}/{p}#restricted" for p in sorted(self._projects)]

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
        endpoint = "search" if self._dc else "search/jql"
        res = self._http.request("GET", f"{self._api}/{endpoint}?{qs}") or {"issues": []}
        out = []
        for raw in res.get("issues", []):
            key = str(raw.get("key", ""))
            if not is_jira_key(key) or parse_jira_key(key)[0] not in self._projects:
                continue  # never return anything outside the allowlist, whatever the API sent
            out.append(self._issue(raw))
            if len(out) >= limit:
                break
        return out

    def get(self, issue_id: str) -> dict | None:
        key = self._check(issue_id)
        raw = self._http.request("GET", f"{self._api}/issue/{key}?fields={_FIELDS},description")
        if raw is None or raw.get("key") != key:
            return None  # a moved issue answers under its new key: treat as not found
        issue = self._issue(raw)
        issue["body"] = adf_text((raw.get("fields") or {}).get("description")).strip()
        res = self._http.request("GET", f"{self._api}/issue/{key}/comment?orderBy=-created&maxResults=50") or {}
        comments = list(reversed(res.get("comments", [])))
        restricted = any(c.get("visibility") or c.get("jsdPublic") is False for c in comments)
        if self._dc and comments and issue["comment_audience"] == PUBLIC:
            # Jira Service Management Data Center marks internal comments with a comment
            # property the issue's comment list doesn't show: assume any may be internal.
            restricted = True
        if restricted:
            # Restricted (role/group) or internal service-desk comments: narrower still.
            issue["read_audiences"] = issue["read_audiences"] + [issue["read_audiences"][0] + "#restricted"]
        issue["comments"] = [{"author": (c.get("author") or {}).get("displayName"),
                              "author_id": self._author_id(c.get("author") or {}),
                              "body": adf_text(c.get("body")).strip(), "created_at": c.get("created")}
                             for c in comments]
        total = int(res.get("total") or len(comments))
        if total > len(comments):
            issue["comments_note"] = f"showing the newest {len(comments)} of {total} comments"
        return issue

    def _author_id(self, author: dict) -> str | None:
        return (author.get("key") or author.get("name")) if self._dc else author.get("accountId")

    def comment(self, issue_id: str, body: str, agent_id: str) -> dict:
        key = self._check(issue_id)
        footer = f"Posted by agent {agent_id} via CommitGuard"
        payload: dict[str, Any] = {"body": wiki_agent_comment(body, footer) if self._dc
                                   else adf_agent_comment(body, footer)}
        res = self._http.request("POST", f"{self._api}/issue/{key}/comment", payload)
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

    def search_audiences(self, query: str) -> list[str]:
        out: list[str] = []
        for t in (self._github, self._jira):
            fn = getattr(t, "search_audiences", None)
            out += fn(query) if fn is not None else []
        return out

    def audience(self, issue_id: str) -> str:
        return self._pick(issue_id).audience(issue_id)

    def repo_audience(self, owner: str, repo: str) -> str:
        """Who can read a GitHub repository (for release reads); only the GitHub side can say."""
        if self._github is None:
            raise PermissionError("GitHub is not configured on this server")
        return str(self._github.repo_audience(owner, repo))

    def principal(self) -> str | None:
        found = [t.principal() for t in (self._github, self._jira) if t is not None]
        if any(p is None for p in found):  # all identities known, or none: never a partial set
            return None
        return ",".join(sorted(p for p in found if p)) or None

    def check_comment(self, issue_id: str, body: str) -> None:
        fn = getattr(self._pick(issue_id), "check_comment", None)
        if fn is not None:
            fn(issue_id, body)

    def comment(self, issue_id: str, body: str, agent_id: str) -> dict:
        return self._pick(issue_id).comment(issue_id, body, agent_id)
