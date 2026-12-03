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

import json
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .trackers import AgentTracker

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
    rationale TEXT NOT NULL,
    evidence TEXT NOT NULL,
    state TEXT NOT NULL DEFAULT 'pending',
    reviewer TEXT,
    decided_at TEXT,
    created_at TEXT NOT NULL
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
MAX_PENDING_PER_ISSUE = 3


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def connect(path: str | Path) -> sqlite3.Connection:
    conn = sqlite3.connect(str(path), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.executescript(SCHEMA)
    return conn


def audit(conn: sqlite3.Connection, actor: str, action: str, detail: dict[str, Any]) -> None:
    conn.execute(
        "INSERT INTO audit (at, actor, action, detail) VALUES (?, ?, ?, ?)",
        (now(), actor, action, json.dumps(detail, sort_keys=True)),
    )


class AgentClient:
    """Everything an agent is allowed to do. Nothing more."""

    def __init__(self, conn: sqlite3.Connection, tracker: AgentTracker, agent_id: str):
        self._conn = conn
        self._tracker = tracker
        self.agent_id = agent_id

    def search(self, query: str = "", status: str | None = None, limit: int = 20) -> list[dict]:
        return self._tracker.search(query, status, max(1, min(limit, 50)))

    def get(self, issue_id: str) -> dict | None:
        return self._tracker.get(issue_id)

    def comment(self, issue_id: str, body: str, run_id: str) -> dict:
        body = body.strip()
        if not body:
            raise ValueError("comment body is empty")
        if len(body) > 4000:
            raise ValueError("comment body is over 4000 characters")
        if self._tracker.get(issue_id) is None:
            raise LookupError(f"issue {issue_id} not found")
        result = self._tracker.comment(issue_id, body, self.agent_id)
        audit(self._conn, f"agent:{self.agent_id}", "comment", {"issue": issue_id, "run": run_id, **result})
        self._conn.commit()
        return result

    def propose(self, issue_id: str, changes: dict, rationale: str, evidence: list[str], run_id: str) -> dict:
        if not changes:
            raise ValueError("no changes proposed")
        unknown = set(changes) - PROPOSABLE_FIELDS
        if unknown:
            raise ValueError(f"cannot propose changes to: {sorted(unknown)}")
        if any(not isinstance(v, str) or len(v) > 200 for v in changes.values()):
            raise ValueError("each proposed value must be a string of at most 200 characters")
        if not rationale.strip():
            raise ValueError("a rationale is required")
        if not evidence:
            raise ValueError("at least one piece of evidence (a link or reference) is required")
        if self._tracker.get(issue_id) is None:
            raise LookupError(f"issue {issue_id} not found")
        pending = self._conn.execute(
            "SELECT COUNT(*) FROM proposals WHERE issue_id = ? AND state = 'pending'", (issue_id,)
        ).fetchone()[0]
        if pending >= MAX_PENDING_PER_ISSUE:
            raise ValueError(f"issue {issue_id} already has {pending} pending proposals; wait for review")
        pid = f"p_{uuid.uuid4().hex[:10]}"
        self._conn.execute(
            "INSERT INTO proposals (id, issue_id, agent_id, run_id, changes, rationale, evidence, created_at)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (pid, issue_id, self.agent_id, run_id, json.dumps(changes, sort_keys=True),
             rationale.strip(), json.dumps(evidence), now()),
        )
        audit(self._conn, f"agent:{self.agent_id}", "propose", {"issue": issue_id, "proposal": pid, "run": run_id})
        self._conn.commit()
        return {"proposal_id": pid, "issue_id": issue_id, "state": "pending",
                "note": "Queued for human review. Nothing on the issue has changed."}

    def my_proposals(self, state: str | None = None) -> list[dict]:
        sql = "SELECT id, issue_id, changes, state, created_at FROM proposals WHERE agent_id = ?"
        args: list[Any] = [self.agent_id]
        if state:
            sql += " AND state = ?"
            args.append(state)
        rows = [dict(r) for r in self._conn.execute(sql + " ORDER BY created_at", args)]
        for r in rows:
            r["changes"] = json.loads(r["changes"])
        return rows
