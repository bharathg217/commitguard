"""Proposal queue, audit log, and the agent-facing client.

Two clients with different powers:

* ``AgentClient`` is the only client the MCP server constructs. It reads issues,
  adds comments and files proposals, through an *agent-side* tracker adapter whose
  interface has no write method for owner, due date or status.
* ``ReviewerClient`` (in ``review.py``, never imported by the server) applies an
  approved proposal through a separate *reviewer-side* adapter and always needs a
  named human.

"An agent may never write a commitment" is therefore structural, not a prompt rule.
"""

from __future__ import annotations

import html
import json
import os
import re
import sqlite3
import unicodedata
import uuid
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

from .trackers import PUBLIC, STATUSES, AgentTracker

SCHEMA = """
CREATE TABLE IF NOT EXISTS issues (
    id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    body TEXT NOT NULL DEFAULT '',
    owner TEXT,
    due_date TEXT,
    status TEXT NOT NULL DEFAULT 'open',
    visibility TEXT NOT NULL DEFAULT 'public',
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS comments (
    id TEXT PRIMARY KEY,
    issue_id TEXT NOT NULL,
    author TEXT NOT NULL,
    body TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS proposals (
    id TEXT PRIMARY KEY,
    issue_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    run_id TEXT NOT NULL,
    changes TEXT NOT NULL,
    before TEXT NOT NULL DEFAULT '{}',
    rationale TEXT NOT NULL,
    evidence TEXT NOT NULL,
    state TEXT NOT NULL DEFAULT 'pending',
    reviewer TEXT,
    decided_at TEXT,
    created_at TEXT NOT NULL,
    expires_at TEXT
);
CREATE TABLE IF NOT EXISTS reads (
    agent_id TEXT NOT NULL,
    audience TEXT NOT NULL,
    at TEXT NOT NULL,
    PRIMARY KEY (agent_id, audience)
);
CREATE TABLE IF NOT EXISTS release_gates (
    run_id INTEGER NOT NULL,
    environment TEXT NOT NULL,
    proposal_id TEXT NOT NULL,
    repo TEXT NOT NULL,
    sha TEXT NOT NULL,
    state TEXT NOT NULL DEFAULT 'waiting',
    created_at TEXT NOT NULL,
    PRIMARY KEY (run_id, environment)
);
CREATE UNIQUE INDEX IF NOT EXISTS release_gates_one_run_per_proposal ON release_gates (proposal_id);
CREATE TABLE IF NOT EXISTS webhook_deliveries (
    delivery TEXT PRIMARY KEY,
    body_sha256 TEXT NOT NULL UNIQUE,
    at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    at TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    detail TEXT NOT NULL
);
"""

PROPOSABLE_FIELDS = frozenset({"owner", "due_date", "status", "title"})
MAX_PENDING_PER_ISSUE = 5          # all agents together, so one issue can't become a dump
MAX_PENDING_PER_AGENT_ISSUE = 2    # one agent can't fill an issue's slots and block others
MAX_PENDING_PER_AGENT = 20         # one looping or hijacked agent can't flood the whole queue
MAX_EVIDENCE = 10
PROPOSAL_TTL_DAYS = 7
LEAK_MEMORY_HOURS = 24  # how long the leak guard remembers what an agent has read


def now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def connect(path: str | Path) -> sqlite3.Connection:
    """Open the database. One connection must not be used by two threads at once: the server
    serializes tool calls on it (see server.build_server). Other processes (the review CLI)
    get their own connection; WAL mode and a busy timeout let them work alongside the server."""
    conn = sqlite3.connect(str(path), check_same_thread=False, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout = 10000")
    if str(path) != ":memory:":
        conn.execute("PRAGMA journal_mode = WAL")
    conn.execute("PRAGMA foreign_keys = ON")
    conn.executescript(SCHEMA)
    have = {r[1] for r in conn.execute("PRAGMA table_info(proposals)")}
    for column in ("agent_principal", "leak_sources", "decision_nonce", "kind", "approved_until"):
        if column not in have:  # databases created by older versions
            conn.execute(f"ALTER TABLE proposals ADD COLUMN {column} TEXT")  # noqa: S608 - fixed names
    conn.commit()
    return conn


def key_hashes_from_env(var: str) -> dict[str, str]:
    """``name=<sha256 hex of its key>,...`` from an environment variable: {hash: name}.
    Only hashes are configured; keys are never stored."""
    import re as _re
    keys: dict[str, str] = {}
    for item in os.environ.get(var, "").split(","):
        if not item.strip():
            continue
        name, sep, digest = item.strip().partition("=")
        digest = digest.strip().lower()
        if not sep or not _re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", name.strip()) or len(digest) != 64 \
                or any(c not in "0123456789abcdef" for c in digest):
            raise ValueError(f"{var} entries look like name=<64 hex characters>")
        keys[digest] = name.strip()
    return keys


def name_for_key(keys: dict[str, str], authorization: str | None) -> str | None:
    """Whose bearer key this is, or None. Compares hashes in constant time."""
    import hashlib
    import hmac
    if not authorization or not authorization.startswith("Bearer "):
        return None
    digest = hashlib.sha256(authorization[7:].strip().encode()).hexdigest()
    found = None
    for known, name in keys.items():
        if hmac.compare_digest(known, digest):
            found = name
    return found


def audit(conn: sqlite3.Connection, actor: str, action: str, detail: dict[str, Any]) -> None:
    conn.execute(
        "INSERT INTO audit (at, actor, action, detail) VALUES (?, ?, ?, ?)",
        (now(), actor, action, json.dumps(detail, sort_keys=True)),
    )


# Control, zero-width, bidi and Unicode line-break characters: refused in all agent text.
# U+0085/U+2028/U+2029 start a new line for some bots (JavaScript regexes), and invisible
# characters (U+2060-2064, U+FEFF) can hide a command at the start of a line.
_CONTROL = re.compile(r"[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u00ad\u034f\u115f\u1160\u180e"
                      r"\u200b-\u200f\u2028-\u202e\u2060-\u2064\u2066-\u2069\u3164\ufeff\uffa0"
                      # The rest of Unicode's default-ignorable characters, shown as nothing: tag
                      # characters and variation selectors can spell out whole hidden messages that
                      # a reviewer would approve without seeing.
                      r"\u17b4\u17b5\u180b-\u180f\u2065\u206a-\u206f\ufe00-\ufe0d\ufff0-\ufffb"
                      r"\U0001bca0-\U0001bca3\U0001d173-\U0001d17a\U000e0000-\U000e0fff]"
                      # U+FE0E/FE0F pick text or emoji style: kept only right after a symbol, or in a keycap.
                      r"|(?<![\u00a9\u00ae\u203c-\u3299\U0001f000-\U0001faff])[\ufe0e\ufe0f]"
                      r"(?!(?<=[0-9#*].)\u20e3)")
# A GitHub login, or a Jira Cloud account id (Jira Cloud has no usernames):
# 24 hex characters, or "<digits>:<uuid>". GitHub Enterprise Managed Users logins end in
# "_shortcode", and Jira Data Center user names may contain "." "_" "@" "+" "-", so a
# name of letters, digits and those characters (up to 64) is accepted too.
_OWNER = re.compile(r"^(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})"
                    r"|[0-9a-f]{24}|[0-9]{1,10}:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
                    r"|[A-Za-z0-9][A-Za-z0-9._@+-]{0,63})?$",
                    re.ASCII)
_DATE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}$", re.ASCII)
# A command at the start of a line, also behind markdown quote or list markers ("> /ok", "- /ok").
_SLASH_COMMAND = re.compile(r"(?m)^[\s>*+\-]*[/.!][A-Za-z][\w-]*")
# A real-looking address: local part starts with a letter or digit and isn't glued to more
# text, and the domain ends in letters. Anything else around an @ is defused.
# An address someone could visit: after a private read, a comment carrying one is held,
# even though GitHub shows agent text as inert code (a person or a bot could still follow it).
# Checked on the text with HTML entities decoded.
_LINK = re.compile(r"(?<![a-z0-9+.\-])[a-z][a-z0-9+.\-]*:[/\\]|(?:^|[\s(<\[\"'])(?://|\\\\)\S|\bwww\.|"
                   r"\b(?:mailto|data|javascript|tel|https?):|\b\d{1,3}(?:\.\d{1,3}){3}\b", re.IGNORECASE)
_BARE_EMAIL = re.compile(r"(?<![^\s@])[^\s@]+@[A-Za-z0-9\-]+\.[A-Za-z0-9.\-]+")
_EMAIL = re.compile(r"(?<![A-Za-z0-9._%+\-])[A-Za-z0-9][A-Za-z0-9._%+\-]*@"
                    r"[A-Za-z0-9](?:[A-Za-z0-9\-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9\-]*[A-Za-z0-9])?)*"
                    r"\.[A-Za-z]{2,}(?![A-Za-z0-9\-]|\.[A-Za-z0-9])")
# Bot triggers that many repos match anywhere in a comment (e.g. contains('/approve')).
DEFAULT_TRIGGERS = ("/approve", "/lgtm", "/merge", "/deploy", ".deploy", "/close", "/reopen", "/assign",
                    "/unassign", "/retest", "/hold", "/cherry-pick", "/label", "/milestone", "/commitguard")
# An @ not glued to a word (so a@b.com stays an email), or @ written as an HTML entity.
_MENTION_LIKE = re.compile(r"@|&#0*64;|&#x0*40;|&commat;", re.IGNORECASE)


def _clean(value: str, field: str, max_len: int) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{field} must be text")
    if _CONTROL.search(value):
        raise ValueError(f"{field} contains control or bidirectional characters")
    value = value.strip()
    if len(value) > max_len:
        raise ValueError(f"{field} is over {max_len} characters")
    return value


def validate_changes(changes: dict) -> dict[str, str]:
    if not isinstance(changes, dict) or not changes:
        raise ValueError("no changes proposed")
    unknown = set(changes) - PROPOSABLE_FIELDS
    if unknown:
        raise ValueError(f"cannot propose changes to: {sorted(unknown)}")
    out: dict[str, str] = {}
    for field, raw in changes.items():
        value = _clean(raw, field, 200)
        if field == "status" and value not in STATUSES:
            raise ValueError(f"status must be one of {list(STATUSES)}")
        if field == "owner" and not _OWNER.match(value):
            raise ValueError("owner must be a GitHub username, a Jira account id or a Jira Data Center user name, "
                             "or empty to unassign")
        if field == "due_date":
            if not _DATE.match(value):
                raise ValueError("due_date must be YYYY-MM-DD")
            date.fromisoformat(value)
        if field == "title" and not value:
            raise ValueError("title cannot be empty")
        out[field] = value
    return out


def _has_address(body: str) -> bool:
    text = html.unescape(html.unescape(unicodedata.normalize("NFKC", body)))  # double-encoded too
    # Drop combining and format characters, and read ideographic full stops as dots.
    text = "".join(c for c in text if unicodedata.category(c) not in ("Mn", "Cf")).replace("\u3002", ".")
    return bool(_LINK.search(text) or _EMAIL.search(text) or _BARE_EMAIL.search(text))


def prepare_comment(body: str) -> str:
    """Comments can't change fields, but some repos run bots that act on slash commands
    (/close, /assign) or notify people on @mentions. Refuse the first, defuse the second."""
    body = _clean(body, "comment", 4000)
    if not body:
        raise ValueError("comment body is empty")
    folded = unicodedata.normalize("NFKC", body)  # fullwidth "／close" -> "/close"
    if re.search(r"`{64,}", folded):
        raise ValueError("comments can't contain 64 or more backticks in a row")
    if _SLASH_COMMAND.search(folded):
        raise ValueError("comments can't contain lines starting with a slash or dot command (e.g. /close); "
                         "rephrase it")
    # Many bots match a trigger anywhere in a comment (contains('/approve')), so any occurrence
    # is refused, however it is glued to the text around it, inside a link or not.
    lowered = folded.casefold()
    extra = [t.strip().casefold() for t in os.environ.get("COMMITGUARD_COMMENT_TRIGGERS", "").split(",") if t.strip()]
    for trigger in (*DEFAULT_TRIGGERS, *extra):
        if trigger in lowered:
            raise ValueError(f"comments can't contain the bot command '{trigger}'; rephrase it")
    # A zero-width space after every @ (and @ written as an HTML entity) that isn't part of an
    # email address: no mention is created and nobody is notified.
    emails = {m.span() for m in _EMAIL.finditer(body)}

    def defuse(m: re.Match) -> str:
        inside_email = any(a <= m.start() < b for a, b in emails)
        return m.group(0) if inside_email and m.group(0) == "@" else "@\u200b"
    return _MENTION_LIKE.sub(defuse, body)


class AgentClient:
    """Everything an agent is allowed to do. Nothing more."""

    def __init__(self, conn: sqlite3.Connection, tracker: AgentTracker, agent_id: str, releases: Any = None):
        self._conn = conn
        self._tracker = tracker
        self.agent_id = agent_id
        self._principal: str | None = None
        self._releases = releases  # a releases.ReleaseReader (GET only), or None

    # ---- leak guard memory -------------------------------------------------------
    # Every place this agent has read from, kept in the database for LEAK_MEMORY_HOURS so
    # a restart, a reconnect or a second CommitGuard process does not wipe it. A comment
    # goes out directly only if everything read was public or from where it is going.
    def remember(self, audience: str) -> None:
        if audience == PUBLIC:
            return
        self._conn.execute("INSERT INTO reads (agent_id, audience, at) VALUES (?, ?, ?) "
                           "ON CONFLICT(agent_id, audience) DO UPDATE SET at = excluded.at",
                           (self.agent_id, audience, now()))
        self._conn.commit()

    @property
    def read_from(self) -> set[str]:
        since = (datetime.now(UTC) - timedelta(hours=LEAK_MEMORY_HOURS)).isoformat(timespec="seconds")
        return {r[0] for r in self._conn.execute(
            "SELECT audience FROM reads WHERE agent_id = ? AND at >= ?", (self.agent_id, since))}

    def _audience(self, issue_id: str) -> str:
        fn = getattr(self._tracker, "audience", None)
        return fn(issue_id) if fn else PUBLIC

    def _read_audiences(self, issue: dict) -> list[str]:
        return list(issue.get("read_audiences") or [self._audience(issue["id"])])

    def _comment_audience(self, issue: dict) -> str:
        return str(issue.get("comment_audience") or self._audience(issue["id"]))

    def _sources_for(self, issue: dict) -> list[str]:
        target = self._comment_audience(issue)
        return sorted(a for a in self.read_from if a not in (PUBLIC, target))

    def principal(self) -> str | None:
        """Who the agent's tracker token belongs to (e.g. github:octocat), so a reviewer
        holding a token for the same account can be refused."""
        if self._principal is None:
            fn = getattr(self._tracker, "principal", None)
            self._principal = fn() if fn else None
        return self._principal

    def _required_principal(self) -> str | None:
        """Fail closed: on a real tracker, a proposal is filed only when we know which
        account the agent's token belongs to, so approval can refuse that same account."""
        if getattr(self._tracker, "principal", None) is None:
            return None  # the local demo tracker has no accounts
        principal = self.principal()
        if not principal:
            raise ValueError("couldn't confirm which tracker account the agent's token belongs to "
                             "(GitHub /user or Jira /myself failed); nothing was filed, try again")
        return principal

    def search(self, query: str = "", status: str | None = None, limit: int = 20) -> list[dict]:
        if status is not None and status not in STATUSES:
            raise ValueError(f"status must be one of {list(STATUSES)}")
        query = _clean(query or "", "query", 200)
        results = self._tracker.search(query, status, max(1, min(int(limit), 50)))
        searched = getattr(self._tracker, "search_audiences", None)
        for a in searched(query) if searched else []:
            self.remember(a)  # what a search can reveal without returning it (Jira restricted comments, an empty result)
        for r in results:
            for a in self._read_audiences(r):
                self.remember(a)
        return results

    def get(self, issue_id: str) -> dict | None:
        issue = self._tracker.get(_clean(issue_id, "issue_id", 220))
        if issue is not None:
            for a in self._read_audiences(issue):
                self.remember(a)
        return issue

    def _require(self, issue_id: str) -> dict:
        issue = self.get(issue_id)
        if issue is None:
            raise LookupError(f"issue {issue_id} not found")
        return issue

    def comment(self, issue_id: str, body: str, run_id: str) -> dict:
        body = prepare_comment(body)
        check = getattr(self._tracker, "check_comment", None)
        if check is not None:
            check(issue_id, body)  # e.g. Jira Data Center: nothing that could leave {noformat}
        issue = self._require(issue_id)
        target = self._comment_audience(issue)
        sources = self._sources_for(issue)
        private_reads = sorted(a for a in self.read_from if a != PUBLIC)
        if not sources and private_reads and _has_address(body):
            sources = private_reads  # a link is a way out, even inside the same private place
        if sources:
            return self._hold_comment(issue["id"], body, target, sources, run_id)
        try:
            result = self._tracker.comment(issue["id"], body, self.agent_id)
        except Exception as exc:
            # A timeout, a 5xx or an unreadable answer: the comment may be on the issue anyway,
            # so the audit log must hold it. Only the error's type: its text isn't ours.
            audit(self._conn, f"agent:{self.agent_id}", "comment_unconfirmed",
                  {"issue": issue["id"], "run": run_id, "body": body, "error": type(exc).__name__})
            self._conn.commit()
            raise
        audit(self._conn, f"agent:{self.agent_id}", "comment",
              {"issue": issue["id"], "run": run_id, "body": body, **result})
        self._conn.commit()
        return result

    def propose(self, issue_id: str, changes: dict, rationale: str, evidence: list[str], run_id: str) -> dict:
        changes = validate_changes(changes)
        rationale = _clean(rationale, "rationale", 1000)
        if not rationale:
            raise ValueError("a rationale is required")
        if not isinstance(evidence, list) or not 1 <= len(evidence) <= MAX_EVIDENCE:
            raise ValueError(f"give 1 to {MAX_EVIDENCE} pieces of evidence (links or references)")
        evidence = [_clean(e, "evidence", 300) for e in evidence]
        if any(not e for e in evidence):
            raise ValueError("evidence items cannot be blank")
        issue = self._require(issue_id)
        key = issue["id"]  # canonical id, so aliases like #07 and #7 share one cap
        before = {f: issue.get(f) for f in changes}
        if issue.get("fingerprint"):
            before["fingerprint"] = issue["fingerprint"]
        # A new title is free text that will be visible wherever the issue is: flag it for
        # the reviewer if this agent has read somewhere more private.
        leak = self._sources_for(issue) if "title" in changes else []
        pid = f"p_{uuid.uuid4().hex[:10]}"
        principal = self._required_principal()
        self._conn.commit()
        self._conn.execute("BEGIN IMMEDIATE")  # count + insert as one unit, safe across processes
        try:
            self._check_caps(key)
            self._conn.execute(
                "INSERT INTO proposals (id, issue_id, agent_id, run_id, changes, before, rationale, evidence,"
                " created_at, expires_at, agent_principal, leak_sources, decision_nonce)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (pid, key, self.agent_id, run_id, json.dumps(changes, sort_keys=True),
                 json.dumps(before, sort_keys=True), rationale, json.dumps(evidence), now(),
                 (datetime.now(UTC) + timedelta(days=PROPOSAL_TTL_DAYS)).isoformat(timespec="seconds"),
                 principal, json.dumps(leak) if leak else None, uuid.uuid4().hex),
            )
            audit(self._conn, f"agent:{self.agent_id}", "propose",
                  {"issue": key, "proposal": pid, "run": run_id, "changes": changes})
            self._conn.commit()
        except BaseException:
            self._conn.rollback()
            raise
        return {"proposal_id": pid, "issue_id": key, "state": "pending", "expires_in_days": PROPOSAL_TTL_DAYS,
                "note": "Queued for human review. Nothing on the issue has changed."}

    def propose_release(self, repo: str, environment: str, sha: str, ref: str | None, artifacts: list,
                        rationale: str, evidence: list[str], required_checks: list | None = None,
                        ticket: str | None = None, pull_request: int | None = None, run_id: str = "") -> dict:
        """File a release proposal: read-only checks (the ref's head and the commit's checks),
        then a pending proposal for a person. Nothing is deployed, and nothing here can deploy."""
        from .releases import file_release
        if self._releases is None:
            raise PermissionError("releases aren't set up on this server (COMMITGUARD_GITHUB_TOKEN and "
                                  "COMMITGUARD_GITHUB_REPOS are needed)")
        # What the agent reads to check a release is part of a repository: the leak guard remembers it.
        # When the issue tracker can't say who may read the repository (Jira for issues, the demo
        # tracker, or a routed tracker without GitHub), the read counts as private (fail closed).
        try:
            owner, name = repo.lower().split("/", 1)
            if f"{owner}/{name}" in self._releases.repos:
                fn = getattr(self._tracker, "repo_audience", None)
                label = None
                if fn is not None:
                    try:
                        label = fn(owner, name)
                    except PermissionError:
                        label = None
                self.remember(label or f"github:{self._releases.site.host}/{owner}/{name}")
        except ValueError:
            pass  # file_release refuses a malformed repo below
        principal = None
        if getattr(self._tracker, "principal", None) is not None:
            principal = self._required_principal()
        else:
            principal = self._releases.principal()
            if not principal:
                raise ValueError("couldn't confirm which GitHub account the agent's token belongs to; "
                                 "nothing was filed, try again")
        return file_release(self._conn, self._releases, requester_kind="agent", requester=self.agent_id,
                            repo=repo, env=environment, sha=sha, ref=ref, artifact_list=artifacts,
                            checks=required_checks, rationale=rationale, evidence=evidence, ticket_id=ticket,
                            pr=pull_request, principal=principal, run_id=run_id)

    def _check_caps(self, key: str) -> None:
        def count(where: str, *args: str) -> int:
            return self._conn.execute(
                "SELECT COUNT(*) FROM proposals WHERE state IN ('pending', 'applying')"  # noqa: S608
                f" AND (expires_at IS NULL OR expires_at >= ?) AND {where}", (now(), *args)).fetchone()[0]
        if count("issue_id = ? AND agent_id = ?", key, self.agent_id) >= MAX_PENDING_PER_AGENT_ISSUE:
            raise ValueError(f"you already have {MAX_PENDING_PER_AGENT_ISSUE} pending proposals on {key}; "
                             "wait for review")
        if count("agent_id = ?", self.agent_id) >= MAX_PENDING_PER_AGENT:
            raise ValueError(f"you have {MAX_PENDING_PER_AGENT} pending proposals; wait for review")
        if count("issue_id = ?", key) >= MAX_PENDING_PER_ISSUE:
            raise ValueError(f"issue {key} already has {MAX_PENDING_PER_ISSUE} pending proposals; wait for review")

    def _hold_comment(self, key: str, body: str, target: str, sources: list[str], run_id: str) -> dict:
        """The leak guard: this run has read from a more private place than where the comment
        is going, so the comment waits in the review queue instead of being posted."""
        pid = f"p_{uuid.uuid4().hex[:10]}"
        principal = self._required_principal()
        where = "a public place" if target == PUBLIC else target
        rationale = (f"Held by the leak guard: this run read from {', '.join(sources)}, "
                     f"and the comment would be visible in {where}.")
        self._conn.commit()
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            self._check_caps(key)
            self._conn.execute(
                "INSERT INTO proposals (id, issue_id, agent_id, run_id, changes, before, rationale, evidence,"
                " created_at, expires_at, agent_principal, leak_sources, decision_nonce)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                # The target audience is a before-value: approval re-checks it, so a comment
                # reviewed for one audience is never posted after the issue became more public.
                (pid, key, self.agent_id, run_id, json.dumps({"comment": body}),
                 json.dumps({"comment_audience": target}), rationale,
                 json.dumps(sources), now(),
                 (datetime.now(UTC) + timedelta(days=PROPOSAL_TTL_DAYS)).isoformat(timespec="seconds"),
                 principal, json.dumps(sources), uuid.uuid4().hex),
            )
            audit(self._conn, f"agent:{self.agent_id}", "comment_held",
                  {"issue": key, "proposal": pid, "run": run_id, "read_from": sources, "target": target})
            self._conn.commit()
        except BaseException:
            self._conn.rollback()
            raise
        return {"state": "held", "proposal_id": pid, "issue_id": key,
                "note": rationale + " A person must approve it before it is posted. Nothing was posted."}

    def my_proposals(self, state: str | None = None) -> list[dict]:
        sql = ("SELECT id, issue_id, changes, state, created_at, expires_at, leak_sources FROM proposals"
               " WHERE agent_id = ?")
        args: list[Any] = [self.agent_id]
        if state:
            sql += " AND state = ?"
            args.append(state)
        rows = [dict(r) for r in self._conn.execute(sql + " ORDER BY created_at", args)]
        for r in rows:
            r["changes"] = json.loads(r["changes"])
            if "comment" in r["changes"]:
                # A held comment may carry private text: never hand it back to the agent, which
                # could repost it once its leak-guard memory has expired.
                r["changes"] = {"comment": f"(held comment, {len(r['changes']['comment'])} characters, not shown)"}
            elif r.get("leak_sources") and "title" in r["changes"]:
                r["changes"] = {**r["changes"], "title": "(title written after a private read, not shown)"}
            r.pop("leak_sources", None)
        return rows
