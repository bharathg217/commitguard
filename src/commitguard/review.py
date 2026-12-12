"""The human side. The MCP server never imports this module (a test enforces it).

Applying a proposal is the only way an issue's owner, due date or status changes,
and it always needs a named reviewer. Each decision is applied, recorded and
audited together: if applying to the tracker fails, the proposal stays pending.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import shutil
import sqlite3
import subprocess  # noqa: S404 - runs ssh-keygen with fixed argument lists, never a shell
import tempfile
import time
import uuid
from dataclasses import dataclass
from typing import Any

from . import sshsig
from .store import audit, now
from .trackers import (
    _NAME,
    AGENT_ALLOW,
    ApplyUncertain,
    GitHubAgentTracker,
    GitHubHTTP,
    SqliteAgentTracker,
    _now,
    parse_issue_id,
)

REVIEWER_ALLOW = AGENT_ALLOW + [
    ("PATCH", re.compile(rf"/repos/{_NAME}/{_NAME}/issues/[0-9]+", re.ASCII)),
    ("GET", re.compile(r"/user")),
]


# --------------------------------------------------------------------------- signed decisions
# With COMMITGUARD_APPROVAL_SIGNERS set (an ssh allowed_signers file), every approve or
# reject must carry an SSH signature over the proposal's digest from a listed key. Use a key
# that needs a human for every signature (a macOS Secure Enclave key with "Requires
# Authentication" via Secretive, or a FIDO2 security key): then no process on the machine,
# an AI agent included, can approve, even with the reviewer's files and tokens.
SIGNATURE_NAMESPACE = "commitguard"


def rotate_nonce(conn: sqlite3.Connection, proposal_id: str) -> None:
    """After a signed decision fails for any reason, retire its signature: a new nonce
    changes the digest, so the same signature can't be tried again later."""
    with conn:
        conn.execute("UPDATE proposals SET decision_nonce = ? WHERE id = ? AND state = 'pending'",
                     (uuid.uuid4().hex, proposal_id))


def proposal_digest(row: Any) -> str:
    """sha256 over everything the reviewer is deciding on. Any change to the proposal
    after it was shown (or signed) gives a different digest."""
    fields = {k: row[k] for k in ("id", "issue_id", "agent_id", "agent_principal", "changes", "before",
                                  "rationale", "evidence", "created_at", "expires_at", "decision_nonce")}
    return hashlib.sha256(json.dumps(fields, sort_keys=True).encode()).hexdigest()


DECISION_LIFETIME_SECONDS = 900  # a signed decision is good for 15 minutes


def decision_message(decision: str, proposal_id: str, digest: str, signed_at: int) -> bytes:
    return f"commitguard-decision:v2:{decision}:{proposal_id}:{digest}:{signed_at}".encode()


def _split_signature(signature: str) -> tuple[int | None, str]:
    """Signed decisions travel as 't=<unix time>' on the first line, then the SSH signature."""
    head, _, rest = (signature or "").partition("\n")
    if head.startswith("t=") and head[2:].isascii() and head[2:].isdigit() and len(head) <= 14:
        return int(head[2:]), rest
    return None, signature or ""


def _ssh_keygen() -> str:
    path = shutil.which("ssh-keygen")
    if not path:
        raise PermissionError("signed approvals need ssh-keygen (OpenSSH) installed")
    return path


def sign_bytes(message: bytes, key_path: str) -> str:
    """Sign with the reviewer's SSH key (for a key held by an agent such as Secretive, pass
    its .pub file). A Touch ID or security-key prompt appears here."""
    with tempfile.TemporaryDirectory() as d:
        msg = os.path.join(d, "message")
        with open(msg, "wb") as f:
            f.write(message)
        done = subprocess.run([_ssh_keygen(), "-Y", "sign", "-n", SIGNATURE_NAMESPACE, "-f", key_path, msg],  # noqa: S603
                              capture_output=True, text=True, timeout=120)
        if done.returncode != 0:
            raise PermissionError(f"signing failed: {done.stderr.strip()[:200]}")
        with open(msg + ".sig", encoding="ascii") as f:
            return f.read()


def sign_decision(decision: str, proposal_id: str, digest: str, key_path: str) -> str:
    signed_at = int(time.time())
    return f"t={signed_at}\n" + sign_bytes(decision_message(decision, proposal_id, digest, signed_at), key_path)


def _signature_key(signature: str) -> bytes | None:
    """The public key blob inside an armoured SSH signature (SSHSIG format), or None."""
    try:
        body = signature.split("-----BEGIN SSH SIGNATURE-----", 1)[1].split("-----END SSH SIGNATURE-----", 1)[0]
        blob = base64.b64decode("".join(body.split()), validate=True)
        if not blob.startswith(b"SSHSIG"):
            return None
        size = int.from_bytes(blob[10:14], "big")
        return blob[14:14 + size] if 0 < size < 4096 else None
    except (IndexError, ValueError):
        return None


def _listed_keys(signers_file: str) -> set[bytes]:
    keys: set[bytes] = set()
    try:
        lines = open(signers_file, encoding="utf-8").read().splitlines()  # noqa: SIM115
    except OSError:
        return keys
    for line in lines:
        for token in line.split():
            try:
                raw = base64.b64decode(token, validate=True)
            except ValueError:
                continue
            if len(raw) > 11 and raw[4:8] in (b"ssh-", b"ecds", b"sk-s", b"sk-e"):
                keys.add(raw)
    return keys


def verify_signed(signers_file: str, message: bytes, signature: str) -> str | None:
    """The allowed_signers name whose key signed ``message``, or None. A signature whose key
    isn't listed is refused before ssh-keygen starts, so junk can't queue up checks."""
    if not signature or "BEGIN SSH SIGNATURE" not in signature or len(signature) > 8000:
        return None
    key = _signature_key(signature)
    if key is None or key not in _listed_keys(signers_file):
        return None
    if sshsig.verifies(signature, SIGNATURE_NAMESPACE, message) is False:
        return None  # a forgery: refused in microseconds, before any ssh-keygen runs
    keygen = _ssh_keygen()
    with tempfile.TemporaryDirectory() as d:
        sig = os.path.join(d, "message.sig")
        with open(sig, "w", encoding="ascii") as f:
            f.write(signature)
        found = subprocess.run([keygen, "-Y", "find-principals", "-f", signers_file, "-s", sig],  # noqa: S603
                               capture_output=True, text=True, timeout=20)
        names = [n for n in found.stdout.split() if n]
        if found.returncode != 0 or len(names) != 1:
            return None
        checked = subprocess.run([keygen, "-Y", "verify", "-f", signers_file, "-I", names[0],  # noqa: S603
                                  "-n", SIGNATURE_NAMESPACE, "-s", sig],
                                 input=message, capture_output=True, timeout=20)
        return names[0] if checked.returncode == 0 else None


def verify_decision(signers_file: str, decision: str, proposal_id: str, digest: str, signature: str) -> str:
    """Return the signer's name from allowed_signers, or raise PermissionError."""
    signed_at, armored = _split_signature(signature)
    if signed_at is None or "BEGIN SSH SIGNATURE" not in armored or len(armored) > 8000:
        raise PermissionError("a signed decision is required (commitguard approve <id> --sign-with <key>)")
    age = time.time() - signed_at
    if age > DECISION_LIFETIME_SECONDS or age < -60:
        raise PermissionError("this signed decision has expired (they last 15 minutes); sign it again")
    key = _signature_key(armored)
    if key is None or key not in _listed_keys(signers_file):
        raise PermissionError("the signature is not from a key in the allowed signers file")
    message = decision_message(decision, proposal_id, digest, signed_at)
    if sshsig.verifies(armored, SIGNATURE_NAMESPACE, message) is False:
        # Checked in-process first: a forged signature (even one carrying a real public key)
        # never starts ssh-keygen, so a flood of them can't delay a real approval.
        raise PermissionError("the signature does not match this decision on this proposal")
    if not _principals(signers_file, armored):
        raise PermissionError("the signature is not from a key in the allowed signers file")
    signer = verify_signed(signers_file, decision_message(decision, proposal_id, digest, signed_at), armored)
    if signer is None:
        raise PermissionError("the signature does not match this decision on this proposal")
    return signer


@dataclass(frozen=True)
class VerifiedDecision:
    """A decision already proven by something other than an SSH signature (a passkey).

    It names exactly what was proven: one decision on one proposal at one digest. The
    ReviewerClient re-checks all three against the stored proposal before claiming it, so a
    VerifiedDecision for proposal A, or for an older state of it, can't decide anything else.
    ``human_verified`` is True only when the authenticator reported user verification
    (Face ID, fingerprint, PIN) for this decision.
    """

    reviewer: str
    method: str
    decision: str
    proposal_id: str
    digest: str
    human_verified: bool

    def label(self) -> str:
        return f"{self.reviewer} ({self.method})"


def _principals(signers_file: str, signature: str) -> list[str]:
    with tempfile.TemporaryDirectory() as d:
        sig = os.path.join(d, "message.sig")
        with open(sig, "w", encoding="ascii") as f:
            f.write(signature)
        found = subprocess.run([_ssh_keygen(), "-Y", "find-principals", "-f", signers_file, "-s", sig],  # noqa: S603
                               capture_output=True, text=True, timeout=20)
        names = [n for n in found.stdout.split() if n]
        return names if found.returncode == 0 and len(names) == 1 else []


def field_matches(field: str, wanted: Any, current: Any) -> bool:
    """Did a proposed value land? An empty owner means unassigned (the tracker says None),
    and closing as done or closed are the same state on trackers that can't tell them apart."""
    if (wanted or None) == (current or None):
        return True
    if field == "owner" and isinstance(wanted, str) and isinstance(current, str):
        return wanted.casefold() == current.casefold()  # GitHub logins ignore case
    return field == "status" and wanted in ("done", "closed") and current in ("done", "closed")


class SqliteReviewerTracker(SqliteAgentTracker):
    def identity(self) -> str | None:
        return None

    _COLUMNS = {"owner": "owner", "due_date": "due_date", "status": "status", "title": "title"}

    def apply(self, issue_id: str, changes: dict[str, str], reviewer: str) -> None:
        if "comment" in changes:
            self.comment(issue_id, changes["comment"], f"approved-by:{reviewer}")
            return
        cols = [c for c in changes if c in self._COLUMNS]
        if not cols:
            return
        sets = ", ".join(f"{self._COLUMNS[c]} = ?" for c in cols)
        # Column names come from the fixed _COLUMNS map above, never from input; values are bound.
        self._conn.execute(f"UPDATE issues SET {sets}, updated_at = ? WHERE id = ?",  # noqa: S608
                           [changes[c] for c in cols] + [_now(), issue_id])


class GitHubReviewerTracker(GitHubAgentTracker):
    def __init__(self, token: str, repos: list[str], http_cls=GitHubHTTP):
        self._repos = {r.strip().lower() for r in repos if r.strip()}
        if not self._repos:
            raise ValueError("set COMMITGUARD_GITHUB_REPOS")
        self._http = http_cls(token, REVIEWER_ALLOW)
        self._visibility = {}

    def identity(self) -> str | None:
        """The reviewer is whoever owns the reviewer token, not a name typed on the command line."""
        me = self._http.request("GET", "/user") or {}
        return me.get("login")

    def apply(self, issue_id: str, changes: dict[str, str], reviewer: str) -> None:
        if "comment" in changes:
            self.comment(issue_id, changes["comment"], f"held, approved by {reviewer}")
            return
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
            # done/closed close the issue; open, in_progress and blocked mean it's live again.
            patch["state"] = "closed" if s in ("done", "closed") else "open"
            labels = [l for l in labels if not l.startswith("status:")] + [f"status:{s}"]
            patch["labels"] = labels
        if patch:
            self._http.request("PATCH", f"/repos/{owner}/{repo}/issues/{num}", patch)


class ReviewerClient:
    """Applies proposals. Order of operations for every approval:

    1. Claim: move the proposal pending -> applying with a conditional UPDATE. Only one
       reviewer (or process) can win; a rejected or already-claimed proposal can't be applied.
    2. Check it is still current: not expired, and the issue's fields still hold the values
       the agent saw when it proposed. Otherwise release it back to pending and stop, so the
       reviewer never approves something different from what they read.
    3. Apply to the tracker, then record approved + audit. If applying fails the proposal goes
       back to pending. If the process dies after applying but before recording, the proposal
       stays in 'applying' (it can't be approved again) and `commitguard reconcile` resolves it.
    """

    def __init__(self, conn: sqlite3.Connection, tracker, reviewer: str, signers: str | None = None,
                 require_proof: bool = False):
        signers = signers or os.environ.get("COMMITGUARD_APPROVAL_SIGNERS") or None
        name = (reviewer or "").strip()
        verified = tracker.identity() if hasattr(tracker, "identity") else None
        if verified:
            name = verified
        if not name and (signers or require_proof):
            name = "awaiting signature"  # each decision's signature names the human
        if not name or name.casefold().startswith("agent:"):
            raise PermissionError("a named human reviewer is required")
        self._conn = conn
        self._tracker = tracker
        self.reviewer = name
        self.verified = bool(verified)
        fn = getattr(tracker, "principal", None)
        found = fn() if fn else None
        if fn is not None and not found and not isinstance(tracker, SqliteReviewerTracker):
            raise PermissionError("couldn't confirm which tracker account the reviewer token belongs to; "
                                  "nothing can be approved until that works (check the token)")
        self.principals = {p for p in (found or "").split(",") if p}
        self.signers = signers
        # Every decision needs proof: an SSH signature (with signers) or a VerifiedDecision.
        self.require_proof = bool(signers) or require_proof
        self.human_verified = False

    def digest(self, proposal_id: str) -> str:
        row = self._conn.execute("SELECT * FROM proposals WHERE id = ?", (proposal_id,)).fetchone()
        if row is None:
            raise LookupError(f"proposal {proposal_id} not found")
        return proposal_digest(row)

    def _check_signature(self, row: Any, decision: str, signature: str | None,
                         proof: VerifiedDecision | None = None) -> None:
        if proof is not None:
            # Bound to this exact decision on this exact proposal state, or it proves nothing.
            if not isinstance(proof, VerifiedDecision) or proof.decision != decision \
                    or proof.proposal_id != row["id"] or proof.digest != proposal_digest(row):
                raise PermissionError("the passkey confirmation does not match this decision on this proposal")
            self.reviewer, self.verified, self.human_verified = proof.label(), True, bool(proof.human_verified)
            return
        if not self.require_proof:
            return
        if not self.signers:
            raise PermissionError("a passkey-confirmed decision is required (use the review page)")
        signer = verify_decision(self.signers, decision, row["id"], proposal_digest(row), signature or "")
        self.reviewer, self.verified = f"{signer} (signed)", True

    def pending(self, expire: bool = True) -> list[dict]:
        if expire:
            self.expire_stale()
        raw = list(self._conn.execute(
            "SELECT * FROM proposals WHERE (state = 'applying' OR (state = 'pending' AND"
            " (expires_at IS NULL OR expires_at >= ?))) ORDER BY created_at", (now(),)))
        rows = [dict(r, digest=proposal_digest(r)) for r in raw]
        for r in rows:
            for k in ("changes", "before", "evidence"):
                r[k] = json.loads(r[k])
            r["leak_sources"] = json.loads(r["leak_sources"]) if r.get("leak_sources") else []
        return rows

    def expire_stale(self) -> int:
        with self._conn:
            cur = self._conn.execute(
                "UPDATE proposals SET state = 'expired', decided_at = ? WHERE state = 'pending'"
                " AND expires_at IS NOT NULL AND expires_at < ?", (now(), now()))
            if cur.rowcount:
                audit(self._conn, "system", "expire", {"count": cur.rowcount})
        return cur.rowcount

    def _claim(self, proposal_id: str, to_state: str, signed_row: Any = None) -> sqlite3.Row:
        sql, args = "UPDATE proposals SET state = ?, reviewer = ? WHERE id = ? AND state = 'pending'", \
            [to_state, self.reviewer, proposal_id]
        if signed_row is not None:  # only the exact proposal that was signed can be claimed
            sql += " AND decision_nonce IS ? AND changes = ? AND before = ?"
            args += [signed_row["decision_nonce"], signed_row["changes"], signed_row["before"]]
        with self._conn:
            cur = self._conn.execute(sql, args)
        row = self._conn.execute("SELECT * FROM proposals WHERE id = ?", (proposal_id,)).fetchone()
        if row is None:
            raise LookupError(f"proposal {proposal_id} not found")
        if cur.rowcount != 1:
            raise ValueError(f"proposal {proposal_id} is {row['state']}, not pending")
        return row

    def _release(self, proposal_id: str, reason: str) -> None:
        with self._conn:
            # A new nonce changes the digest, so a signature made for this attempt can't be
            # replayed later (say, after the issue drifts back to the values it had).
            self._conn.execute(
                "UPDATE proposals SET state = 'pending', reviewer = NULL, decision_nonce = ? "
                "WHERE id = ? AND state = 'applying'", (uuid.uuid4().hex, proposal_id))
            audit(self._conn, self.reviewer, "approve_aborted", {"proposal": proposal_id, "reason": reason})

    def approve(self, proposal_id: str, allow_leak: bool = False, signature: str | None = None,
                proof: VerifiedDecision | None = None) -> dict:
        self.expire_stale()
        proven = self.require_proof or proof is not None
        if proven:  # verify before claiming, against the proposal exactly as stored
            pre = self._conn.execute("SELECT * FROM proposals WHERE id = ?", (proposal_id,)).fetchone()
            if pre is None:
                raise LookupError(f"proposal {proposal_id} not found")
            self._check_signature(pre, "approve+leak" if allow_leak else "approve", signature, proof)
        row = self._claim(proposal_id, "applying", signed_row=pre if proven else None)
        if proven and proposal_digest(row) != proposal_digest(pre):
            self._release(proposal_id, "proposal changed after signing")
            raise PermissionError("the proposal changed after it was signed")
        agent_principals = {p for p in (row["agent_principal"] or "").split(",") if p}
        if self.principals and not agent_principals:
            # Fail closed: without the agent's account we can't rule out self-approval.
            self._release(proposal_id, "agent account unknown")
            raise PermissionError("this proposal doesn't record which account the agent used, so "
                                  "self-approval can't be ruled out; reject it and let the agent re-propose")
        if row["agent_id"].casefold() == self.reviewer.casefold() or agent_principals & self.principals:
            self._release(proposal_id, "self-approval")
            raise PermissionError("the reviewer token belongs to the same account as the agent's token; "
                                  "use a different account to approve")
        changes = json.loads(row["changes"])
        if row["leak_sources"] and "comment" not in changes and not allow_leak:
            self._release(proposal_id, "leak acknowledgement required")
            raise PermissionError(
                f"this new title was written after the agent read {', '.join(json.loads(row['leak_sources']))}; "
                "check it carries nothing private, then approve with --allow-leak")
        before = json.loads(row["before"] or "{}")
        try:
            current = self._tracker.get(row["issue_id"])
        except Exception as exc:
            # Never leave a claim behind: a stuck 'applying' row blocks the issue's queue.
            self._release(proposal_id, f"could not read issue: {type(exc).__name__}")
            raise
        if current is None:
            self._release(proposal_id, "issue not found")
            raise LookupError(f"issue {row['issue_id']} not found")
        drift = {f: {"when_proposed": v, "now": current.get(f)} for f, v in before.items() if current.get(f) != v}
        if drift:
            self._release(proposal_id, "issue changed since proposal")
            raise ValueError(f"issue changed since this was proposed, re-check before approving: {drift}")
        with self._conn:
            audit(self._conn, self.reviewer, "apply_started", {"proposal": proposal_id, "issue": row["issue_id"]})
        try:
            if isinstance(self._tracker, SqliteReviewerTracker):
                # Same database: apply and record in one transaction.
                with self._conn:
                    self._tracker.apply(row["issue_id"], changes, self.reviewer)
                    self._finalize(proposal_id, row, changes)
            else:
                self._tracker.apply(row["issue_id"], changes, self.reviewer)
                self._verify_landed(row["issue_id"], changes)
                with self._conn:
                    self._finalize(proposal_id, row, changes)
        except ApplyUncertain as exc:
            # Something may have been written. Releasing to pending would let a second
            # approval apply it twice (or trip the drift check forever), so it stays
            # 'applying' until reconcile compares the tracker with the change.
            with self._conn:
                audit(self._conn, self.reviewer, "apply_uncertain", {"proposal": proposal_id, "reason": str(exc)})
            raise ValueError(f"{exc}. The proposal stays 'applying'; "
                             f"run: commitguard reconcile {proposal_id}") from None
        except Exception as exc:
            if self._conn.execute("SELECT state FROM proposals WHERE id = ?",
                                  (proposal_id,)).fetchone()[0] == "applying":
                self._release(proposal_id, f"apply failed: {type(exc).__name__}")
            raise
        return {"proposal_id": proposal_id, "state": "approved", "applied": changes,
                "reviewer": self.reviewer, "reviewer_verified": self.verified, "human_verified": self.human_verified}

    def _verify_landed(self, issue_id: str, changes: dict) -> None:
        """Re-read after writing: GitHub silently drops assignee and label changes from an
        account without triage access, and an answered write isn't proof it took effect."""
        if "comment" in changes:
            return
        try:
            current = self._tracker.get(issue_id) or {}
        except Exception as exc:
            raise ApplyUncertain(f"wrote to {issue_id} but couldn't re-read it ({type(exc).__name__})") from None
        missing = [f for f, v in changes.items() if not field_matches(f, v, current.get(f))]
        if missing:
            raise ApplyUncertain(f"the tracker accepted the write but {', '.join(missing)} didn't change "
                                 "(does the reviewer account have triage access?)")

    def _finalize(self, proposal_id: str, row: sqlite3.Row, changes: dict) -> None:
        cur = self._conn.execute(
            "UPDATE proposals SET state = 'approved', decided_at = ? WHERE id = ? AND state = 'applying'",
            (now(), proposal_id))
        if cur.rowcount != 1:
            raise RuntimeError("proposal state changed during approval")
        audit(self._conn, self.reviewer, "approve",
              {"proposal": proposal_id, "issue": row["issue_id"], "changes": changes,
               "verified_reviewer": self.verified, "human_verified": self.human_verified})

    def reject(self, proposal_id: str, reason: str = "", signature: str | None = None,
               proof: VerifiedDecision | None = None) -> dict:
        proven = self.require_proof or proof is not None
        if proven:
            pre = self._conn.execute("SELECT * FROM proposals WHERE id = ?", (proposal_id,)).fetchone()
            if pre is None:
                raise LookupError(f"proposal {proposal_id} not found")
            self._check_signature(pre, "reject", signature, proof)
        row = self._claim(proposal_id, "rejected", signed_row=pre if proven else None)
        with self._conn:
            self._conn.execute("UPDATE proposals SET decided_at = ? WHERE id = ?", (now(), proposal_id))
            audit(self._conn, self.reviewer, "reject",
                  {"proposal": proposal_id, "issue": row["issue_id"], "reason": reason[:500]})
        return {"proposal_id": proposal_id, "state": "rejected", "reviewer": self.reviewer,
                "human_verified": self.human_verified}

    def reconcile(self, proposal_id: str) -> dict:
        """For a proposal stuck in 'applying' after a crash: compare the tracker with the change."""
        row = self._conn.execute("SELECT * FROM proposals WHERE id = ?", (proposal_id,)).fetchone()
        if row is None or row["state"] != "applying":
            raise ValueError("only proposals stuck in 'applying' can be reconciled")
        changes = json.loads(row["changes"])
        current = self._tracker.get(row["issue_id"]) or {}
        posted = [str(c.get("body", "")) for c in current.get("comments", [])]
        landed = {f: (any(v[:200] in b for b in posted) if f == "comment" else field_matches(f, v, current.get(f)))
                  for f, v in changes.items()}
        applied = all(landed.values())
        if any(landed.values()) and not applied:
            # Half applied: neither "approved" nor "pending" is true. Leave it for a person.
            with self._conn:
                audit(self._conn, self.reviewer, "reconciled",
                      {"proposal": proposal_id, "result": "partial", "landed": landed})
            return {"proposal_id": proposal_id, "state": "applying", "partial": landed,
                    "note": "Part of this change reached the tracker. Finish or revert it by hand, then reject."}
        with self._conn:
            if applied:
                self._finalize(proposal_id, row, changes)
                audit(self._conn, self.reviewer, "reconciled", {"proposal": proposal_id, "result": "applied"})
            else:
                self._conn.execute("UPDATE proposals SET state = 'pending', reviewer = NULL, decision_nonce = ? "
                                   "WHERE id = ?", (uuid.uuid4().hex, proposal_id))
                audit(self._conn, self.reviewer, "reconciled", {"proposal": proposal_id, "result": "not applied"})
        return {"proposal_id": proposal_id, "state": "approved" if applied else "pending"}


# --------------------------------------------------------------------------- jira
from .jira import _API, _KEY_PATH, JIRA_AGENT_ALLOW, JiraAgentTracker, JiraHTTP, jira_status  # noqa: E402

JIRA_REVIEWER_ALLOW = JIRA_AGENT_ALLOW + [
    ("PUT", re.compile(rf"{_API}/issue/{_KEY_PATH}", re.ASCII)),
    ("GET", re.compile(rf"{_API}/issue/{_KEY_PATH}/transitions", re.ASCII)),
    ("POST", re.compile(rf"{_API}/issue/{_KEY_PATH}/transitions", re.ASCII)),
    ("GET", re.compile(rf"{_API}/myself")),
]

_STATUS_CATEGORY = {"open": "new", "in_progress": "indeterminate", "done": "done", "closed": "done"}


class JiraReviewerTracker(JiraAgentTracker):
    def __init__(self, base: str, email: str, token: str, projects: list[str], http_cls=JiraHTTP):
        super().__init__(base, email, token, projects, http_cls)
        self._http = http_cls(base, email, token, JIRA_REVIEWER_ALLOW)

    def identity(self) -> str | None:
        """The reviewer is whoever owns the reviewer API token."""
        me = self._http.request("GET", f"{_API}/myself") or {}
        if not me.get("accountId"):
            return None
        return f"{me.get('displayName') or 'jira-user'} <{me['accountId']}>"

    def _transition_for(self, key: str, target: str) -> str:
        res = self._http.request("GET", f"{_API}/issue/{key}/transitions") or {}
        options = res.get("transitions", [])
        exact = [t for t in options if jira_status({"name": (t.get("to") or {}).get("name", "")}) == target]
        by_cat = [t for t in options
                  if ((t.get("to") or {}).get("statusCategory") or {}).get("key") == _STATUS_CATEGORY.get(target)]
        pick = exact if exact else by_cat
        if len(pick) != 1:
            names = sorted({(t.get("to") or {}).get("name", "?") for t in options})
            raise ValueError(f"no single Jira transition to '{target}' from here; available: {names}")
        return str(pick[0]["id"])

    def apply(self, issue_id: str, changes: dict[str, str], reviewer: str) -> None:
        if "comment" in changes:
            self.comment(issue_id, changes["comment"], f"held, approved by {reviewer}")
            return
        key = self._check(issue_id)
        # Find the transition first, so an impossible status fails before anything is written.
        transition = self._transition_for(key, changes["status"]) if "status" in changes else None
        fields: dict[str, Any] = {}
        if "title" in changes:
            fields["summary"] = changes["title"]
        if "due_date" in changes:
            fields["duedate"] = changes["due_date"]
        if "owner" in changes:
            fields["assignee"] = {"accountId": changes["owner"]} if changes["owner"] else None
        # Status first: a workflow can refuse a transition (validators, required screen
        # fields), and if it does, nothing has been written yet.
        if transition:
            self._http.request("POST", f"{_API}/issue/{key}/transitions", {"transition": {"id": transition}})
        if fields:
            try:
                self._http.request("PUT", f"{_API}/issue/{key}", {"fields": fields})
            except Exception as exc:
                if transition:
                    raise ApplyUncertain(f"status changed on {key} but the field update failed "
                                         f"({type(exc).__name__}); run reconcile") from None
                raise


class RoutedReviewerTracker:
    """Reviewer side of a GitHub + Jira server. Each write goes to the tracker that owns the id."""

    def __init__(self, github=None, jira=None):
        if github is None and jira is None:
            raise ValueError("configure at least one tracker")
        self._github, self._jira = github, jira

    def _pick(self, issue_id: str):
        from .jira import is_jira_key
        t = self._jira if is_jira_key(issue_id) else self._github
        if t is None:
            raise PermissionError("that tracker is not configured for review")
        return t

    def identity(self) -> str | None:
        names = [n for n in (t.identity() for t in (self._github, self._jira) if t is not None) if n]
        return " / ".join(names) or None

    def principal(self) -> str | None:
        found = [t.principal() for t in (self._github, self._jira) if t is not None]
        if any(p is None for p in found):  # all identities known, or none: never a partial set
            return None
        return ",".join(sorted(p for p in found if p)) or None

    def get(self, issue_id: str) -> dict | None:
        return self._pick(issue_id).get(issue_id)

    def apply(self, issue_id: str, changes: dict[str, str], reviewer: str) -> None:
        self._pick(issue_id).apply(issue_id, changes, reviewer)
