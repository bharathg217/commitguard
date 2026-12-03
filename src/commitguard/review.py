"""The human side. The MCP server never imports this module (a test enforces it).

Applying a proposal is the only way an issue's owner, due date or status changes,
and it always needs a named reviewer. Each decision is applied, recorded and
audited together: if applying to the tracker fails, the proposal stays pending.
"""

from __future__ import annotations

import json
import re
import sqlite3
from typing import Any

from .store import audit, now
from .trackers import AGENT_ALLOW, GitHubAgentTracker, GitHubHTTP, SqliteAgentTracker, _now, parse_issue_id

_SEG = r"[A-Za-z0-9_.-]+"
REVIEWER_ALLOW = AGENT_ALLOW + [("PATCH", re.compile(rf"/repos/{_SEG}/{_SEG}/issues/\d+"))]


class SqliteReviewerTracker(SqliteAgentTracker):
    _COLUMNS = {"owner": "owner", "due_date": "due_date", "status": "status", "title": "title"}

    def apply(self, issue_id: str, changes: dict[str, str], reviewer: str) -> None:
        cols = [c for c in changes if c in self._COLUMNS]
        if not cols:
            return
        sets = ", ".join(f"{self._COLUMNS[c]} = ?" for c in cols)
        self._conn.execute(f"UPDATE issues SET {sets}, updated_at = ? WHERE id = ?",
                           [changes[c] for c in cols] + [_now(), issue_id])


class GitHubReviewerTracker(GitHubAgentTracker):
    def __init__(self, token: str, repos: list[str], http_cls=GitHubHTTP):
        self._repos = [r.strip() for r in repos if r.strip()]
        self._http = http_cls(token, REVIEWER_ALLOW)

    def apply(self, issue_id: str, changes: dict[str, str], reviewer: str) -> None:
        owner, repo, num = parse_issue_id(issue_id)
        self._check_repo(owner, repo)
        raw = self._http.request("GET", f"/repos/{owner}/{repo}/issues/{num}")
        if raw is None:
            raise LookupError(f"issue {issue_id} not found")
        labels = [l["name"] for l in raw.get("labels", [])]
        patch: dict[str, Any] = {}
        if "title" in changes:
            patch["title"] = changes["title"]
        if "owner" in changes:
            patch["assignees"] = [changes["owner"]] if changes["owner"] else []
        if "due_date" in changes:
            labels = [l for l in labels if not l.startswith("due:")] + [f"due:{changes['due_date']}"]
            patch["labels"] = labels
        if "status" in changes:
            s = changes["status"]
            if s in ("done", "closed"):
                patch["state"] = "closed"
            elif s == "open":
                patch["state"] = "open"
            labels = [l for l in labels if not l.startswith("status:")] + [f"status:{s}"]
            patch["labels"] = labels
        if patch:
            self._http.request("PATCH", f"/repos/{owner}/{repo}/issues/{num}", patch)


class ReviewerClient:
    def __init__(self, conn: sqlite3.Connection, tracker, reviewer: str):
        if not reviewer or not reviewer.strip() or reviewer.startswith("agent:"):
            raise PermissionError("a named human reviewer is required")
        self._conn = conn
        self._tracker = tracker
        self.reviewer = reviewer.strip()

    def pending(self) -> list[dict]:
        rows = [dict(r) for r in self._conn.execute(
            "SELECT * FROM proposals WHERE state = 'pending' ORDER BY created_at")]
        for r in rows:
            r["changes"] = json.loads(r["changes"])
            r["evidence"] = json.loads(r["evidence"])
        return rows

    def _load(self, proposal_id: str) -> sqlite3.Row:
        row = self._conn.execute("SELECT * FROM proposals WHERE id = ?", (proposal_id,)).fetchone()
        if row is None:
            raise LookupError(f"proposal {proposal_id} not found")
        if row["state"] != "pending":
            raise ValueError(f"proposal {proposal_id} is already {row['state']}")
        return row

    def approve(self, proposal_id: str) -> dict:
        row = self._load(proposal_id)
        if row["agent_id"] == self.reviewer:
            raise PermissionError("the proposing agent cannot approve its own proposal")
        changes = json.loads(row["changes"])
        with self._conn:  # one transaction: tracker change (sqlite), decision and audit together
            self._tracker.apply(row["issue_id"], changes, self.reviewer)
            self._conn.execute(
                "UPDATE proposals SET state = 'approved', reviewer = ?, decided_at = ? WHERE id = ?",
                (self.reviewer, now(), proposal_id))
            audit(self._conn, self.reviewer, "approve",
                  {"proposal": proposal_id, "issue": row["issue_id"], "changes": changes})
        return {"proposal_id": proposal_id, "state": "approved", "applied": changes}

    def reject(self, proposal_id: str, reason: str = "") -> dict:
        row = self._load(proposal_id)
        with self._conn:
            self._conn.execute(
                "UPDATE proposals SET state = 'rejected', reviewer = ?, decided_at = ? WHERE id = ?",
                (self.reviewer, now(), proposal_id))
            audit(self._conn, self.reviewer, "reject",
                  {"proposal": proposal_id, "issue": row["issue_id"], "reason": reason})
        return {"proposal_id": proposal_id, "state": "rejected"}
