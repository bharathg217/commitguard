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
    PUBLIC,
    ApplyUncertain,
    GitHubAgentTracker,
    GitHubHTTP,
    SqliteAgentTracker,
    _now,
    _repo_allowlist,
    parse_github_api_url,
    parse_issue_id,
    principal_realm,
)

REVIEWER_ALLOW = AGENT_ALLOW + [
    ("PATCH", re.compile(rf"/repos/{_NAME}/{_NAME}/issues/[0-9]+", re.ASCII)),
    ("GET", re.compile(r"/user")),
]


# --------------------------------------------------------------------------- signed decisions
# With COMMITGUARD_APPROVAL_SIGNERS set (an ssh allowed_signers file), every approve or
# reject must carry an SSH signature over the proposal's digest from a listed key. Use a key
# that needs a human for every signature (a FIDO2 security key on any OS, or a key such as a
# Secretive Secure Enclave key on a Mac that requires Touch ID): then no process on the
# machine, an AI agent included, can approve, even with the reviewer's files and tokens.
# FIDO2 signatures must carry the user-presence (touch) flag; ssh-keygen doesn't check it.
SIGNATURE_NAMESPACE = "commitguard"


def rotate_nonce(conn: sqlite3.Connection, proposal_id: str) -> None:
    """After a signed decision fails for any reason, retire its signature: a new nonce
    changes the digest, so the same signature can't be tried again later."""
    with conn:
        conn.execute("UPDATE proposals SET decision_nonce = ? WHERE id = ? AND state = 'pending'",
                     (uuid.uuid4().hex, proposal_id))


def batch_is_spent(conn: sqlite3.Connection, items: dict[str, str]) -> bool:
    """True when no listed proposal is still pending at its signed digest, so the batch
    signature can approve nothing more: every proposal in it was decided, or retired by an
    earlier presentation. Such a batch must change nothing; otherwise replaying an old one
    would rotate the nonces again and make the reviewer's fresh decisions fail as "changed"."""
    for pid, digest in items.items():
        row = conn.execute("SELECT * FROM proposals WHERE id = ?", (pid,)).fetchone()
        if row is not None and row["state"] == "pending" and proposal_digest(row) == digest:
            return False
    return True


def proposal_digest(row: Any) -> str:
    """sha256 over everything the reviewer is deciding on. Any change to the proposal
    after it was shown (or signed) gives a different digest."""
    fields = {k: row[k] for k in ("id", "issue_id", "agent_id", "agent_principal", "changes", "before",
                                  "rationale", "evidence", "created_at", "expires_at", "decision_nonce")}
    kind = row["kind"] if "kind" in row.keys() else None
    if kind:  # release proposals; issue proposals keep the digest older versions computed
        fields["kind"] = kind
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


class Signer:
    """Who signed a decision, and what the signature proves about how it was made."""

    def __init__(self, name: str, key_type: str, fingerprint: str, sk_flags: int | None, touch_declared: bool):
        self.name, self.key_type, self.fingerprint = name, key_type, fingerprint
        self.sk_flags, self.touch_declared = sk_flags, touch_declared

    @property
    def human_proof(self) -> str | None:
        """Why we believe a person acted for this signature, or None.

        - "fido-user-presence": a FIDO2 security key signed with its user-presence flag set,
          which the key sets only when it is touched. Proven by the signature itself.
        - "declared-touch-key": the operator listed this key in COMMITGUARD_TOUCH_KEYS as one
          that needs Touch ID, a PIN or similar for every signature. A declaration, not proof:
          nothing in an ordinary (non-FIDO) signature shows how the key was unlocked.
        """
        if self.sk_flags is not None:
            return "fido-user-presence" if self.sk_flags & sshsig.USER_PRESENT else None
        return "declared-touch-key" if self.touch_declared else None

    def audit(self) -> dict:
        out: dict[str, Any] = {"signer": self.name, "key": self.fingerprint, "key_type": self.key_type}
        if self.sk_flags is not None:
            out["fido_user_present"] = bool(self.sk_flags & sshsig.USER_PRESENT)
            out["fido_user_verified"] = bool(self.sk_flags & sshsig.USER_VERIFIED)
        return out


_FINGERPRINT = re.compile(r"SHA256:[A-Za-z0-9+/]{43}", re.ASCII)


def touch_keys_from_env(value: str | None = None) -> frozenset[str]:
    """COMMITGUARD_TOUCH_KEYS: comma-separated SHA256 fingerprints (``ssh-keygen -lf key.pub``)
    of keys the operator declares need a person for every signature. A malformed entry is an
    error, not silently ignored, so a typo can't quietly change who may approve."""
    raw = os.environ.get("COMMITGUARD_TOUCH_KEYS", "") if value is None else value
    keys = [k.strip() for k in raw.split(",") if k.strip()]
    for k in keys:
        if not _FINGERPRINT.fullmatch(k):
            raise ValueError(f"COMMITGUARD_TOUCH_KEYS: {k[:60]!r} is not a SHA256 key fingerprint "
                             "(run: ssh-keygen -lf <key>.pub and copy the SHA256:... part)")
    return frozenset(keys)


def _check_key_facts(armored: str) -> dict:
    """Refuse a FIDO signature made without a touch, before any slower check runs."""
    facts = sshsig.details(armored)
    if facts is None:
        raise PermissionError("the signature does not match this decision on this proposal")
    flags = facts["sk_flags"]
    if flags is not None and not flags & sshsig.USER_PRESENT:
        raise PermissionError("the security key made this signature without being touched (its user-presence "
                              "flag is not set, as with a key made with -O no-touch-required); CommitGuard "
                              "accepts security-key signatures only with a touch")
    return facts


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
    try:
        _check_key_facts(signature)
    except PermissionError:
        return None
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


def _check_signed(signers_file: str, message: bytes, signed_at: int | None, armored: str,
                  touch_keys: frozenset[str], what: str) -> Signer:
    if signed_at is None or "BEGIN SSH SIGNATURE" not in armored or len(armored) > 8000:
        raise PermissionError(f"a signed decision is required ({what})")
    age = time.time() - signed_at
    if age > DECISION_LIFETIME_SECONDS or age < -60:
        raise PermissionError("this signed decision has expired (they last 15 minutes); sign it again")
    key = _signature_key(armored)
    if key is None or key not in _listed_keys(signers_file):
        raise PermissionError("the signature is not from a key in the allowed signers file")
    if sshsig.verifies(armored, SIGNATURE_NAMESPACE, message) is False:
        # Checked in-process first: a forged signature (even one carrying a real public key)
        # never starts ssh-keygen, so a flood of them can't delay a real approval.
        raise PermissionError("the signature does not match this decision on this proposal")
    facts = _check_key_facts(armored)
    if not _principals(signers_file, armored):
        raise PermissionError("the signature is not from a key in the allowed signers file")
    name = verify_signed(signers_file, message, armored)
    if name is None:
        raise PermissionError("the signature does not match this decision on this proposal")
    return Signer(name, facts["key_type"], facts["fingerprint"], facts["sk_flags"],
                  facts["fingerprint"] in touch_keys)


def check_decision(signers_file: str, decision: str, proposal_id: str, digest: str, signature: str,
                   touch_keys: frozenset[str] = frozenset()) -> Signer:
    """The verified signer of one decision on one proposal, or PermissionError."""
    signed_at, armored = _split_signature(signature)
    return _check_signed(signers_file, decision_message(decision, proposal_id, digest, signed_at or 0),
                         signed_at, armored, touch_keys, "commitguard approve <id> --sign-with <key>")


def verify_decision(signers_file: str, decision: str, proposal_id: str, digest: str, signature: str) -> str:
    """Return the signer's name from allowed_signers, or raise PermissionError."""
    return check_decision(signers_file, decision, proposal_id, digest, signature).name


# --------------------------------------------------------------------------- batch approval
# One signature approves a set of proposals the reviewer looked at together. The signed
# message names every proposal with its digest, so it covers each one exactly as stored,
# and every proposal is then checked and applied on its own, exactly like a single approval.
MAX_BATCH = 50
_PROPOSAL_ID = re.compile(r"p_[0-9a-f]{10}", re.ASCII)
_DIGEST = re.compile(r"[0-9a-f]{64}", re.ASCII)


def batch_items(items: Any) -> dict[str, str]:
    """Validate {proposal_id: digest} (or a list of {"proposal_id", "digest"}). ValueError if bad."""
    if isinstance(items, list):
        pairs = []
        for it in items:
            if not isinstance(it, dict):
                raise ValueError("each batch item needs proposal_id and digest")
            pairs.append((it.get("proposal_id"), it.get("digest")))
    elif isinstance(items, dict):
        pairs = list(items.items())
    else:
        raise ValueError("a batch is a list of proposals")
    if not 1 <= len(pairs) <= MAX_BATCH:
        raise ValueError(f"a batch holds 1 to {MAX_BATCH} proposals; this one has {len(pairs)}")
    out: dict[str, str] = {}
    for pid, digest in pairs:
        if not isinstance(pid, str) or not _PROPOSAL_ID.fullmatch(pid):
            raise ValueError(f"not a proposal id: {str(pid)[:40]!r}")
        if not isinstance(digest, str) or not _DIGEST.fullmatch(digest):
            raise ValueError(f"not a proposal digest for {pid}")
        if pid in out:
            raise ValueError(f"{pid} is in the batch twice")
        out[pid] = digest
    return out


def batch_message(items: dict[str, str], signed_at: int) -> bytes:
    """Ids are fixed-format (p_ + 10 hex) and digests 64 hex, so '=' and ',' can't be
    forged inside them; sorting makes the message independent of the order sent."""
    listed = ",".join(f"{pid}={items[pid]}" for pid in sorted(items))
    return f"commitguard-batch:v1:approve:{signed_at}:{len(items)}:{listed}".encode()


def sign_batch(items: dict[str, str], key_path: str) -> str:
    signed_at = int(time.time())
    return f"t={signed_at}\n" + sign_bytes(batch_message(batch_items(items), signed_at), key_path)


def check_batch(signers_file: str, items: dict[str, str], signature: str,
                touch_keys: frozenset[str] = frozenset()) -> Signer:
    signed_at, armored = _split_signature(signature)
    return _check_signed(signers_file, batch_message(items, signed_at or 0), signed_at, armored, touch_keys,
                         "commitguard approve --batch <id> <id> ... --sign-with <key>")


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


def approved_comment(comment: dict, text: str) -> bool:
    """Is this the comment an approval posts: the whole text, with the approval's attribution?
    The attribution is the last line (GitHub, Jira) or the author (local demo). An agent's own
    comment can hold the same text, but never that last line: its own footer follows its text."""
    body = str(comment.get("body") or "").rstrip()
    if str(comment.get("author") or "").startswith("agent:approved-by:"):
        return body == text
    head, _, footer = body.rpartition("\n")
    return "approved by " in footer and f"\n{text}\n" in f"\n{head}\n"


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
    def __init__(self, token: str, repos: list[str], http_cls=GitHubHTTP, api_url: str | None = None):
        self._repos = _repo_allowlist(repos)
        self._site = parse_github_api_url(api_url)
        self._http = http_cls(token, REVIEWER_ALLOW, base=self._site.api)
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
                 touch_keys: str | None = None, require_proof: bool = False, releases: Any = None):
        signers = signers or os.environ.get("COMMITGUARD_APPROVAL_SIGNERS") or None
        self.touch_keys = touch_keys_from_env(touch_keys)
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
        self.signer: Signer | None = None  # the SSH signer of the current decision, if it was signed
        self.passkey: VerifiedDecision | None = None  # the passkey proof of the current decision, if any
        self.human_verified = False
        self._releases = releases  # a release_gate.ReleaseGate; read from the environment when needed

    def release_gate(self):
        if self._releases is None:
            from .release_gate import gate_from_env
            self._releases = gate_from_env()
        if self._releases is None:
            raise PermissionError("releases need GitHub access on the reviewer side: a GitHub App "
                                  "(COMMITGUARD_GITHUB_APP_ID, COMMITGUARD_GITHUB_APP_KEY_FILE) or "
                                  "COMMITGUARD_REVIEWER_GITHUB_TOKEN, with COMMITGUARD_GITHUB_REPOS")
        return self._releases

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
            # A passkey proves this decision, but never stands in for an SSH signer: forget any
            # signer from an earlier decision so it can't unlock same-account approval here.
            self.signer, self.passkey = None, proof
            self.reviewer, self.verified, self.human_verified = proof.label(), True, bool(proof.human_verified)
            return
        self.signer, self.passkey, self.human_verified = None, None, False
        if not self.require_proof:
            return
        if not self.signers:
            raise PermissionError("a passkey-confirmed decision is required (use the review page)")
        self._signed_by(check_decision(self.signers, decision, row["id"], proposal_digest(row), signature or "",
                                       self.touch_keys))

    def _signed_by(self, signer: Signer) -> None:
        self.signer, self.passkey, self.human_verified = signer, None, False
        self.reviewer, self.verified = f"{signer.name} (signed)", True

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
            if r.get("kind") == "release":
                from .releases import summary
                r["release"] = summary(r)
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
        pre = None
        if self.require_proof or proof is not None:  # verify before claiming, against the proposal as stored
            pre = self._row(proposal_id)
            self._check_signature(pre, "approve+leak" if allow_leak else "approve", signature, proof)
        else:
            self.signer, self.passkey, self.human_verified = None, None, False
        if self._is_release(proposal_id):
            if allow_leak:
                raise PermissionError("--allow-leak doesn't apply to a release proposal")
            return self._approve_release(proposal_id, pre, "single")
        return self._approve_row(proposal_id, pre, allow_leak)

    def _is_release(self, proposal_id: str) -> bool:
        row = self._conn.execute("SELECT kind FROM proposals WHERE id = ?", (proposal_id,)).fetchone()
        return row is not None and row["kind"] == "release"

    def _row(self, proposal_id: str) -> sqlite3.Row:
        row = self._conn.execute("SELECT * FROM proposals WHERE id = ?", (proposal_id,)).fetchone()
        if row is None:
            raise LookupError(f"proposal {proposal_id} not found")
        return row

    def approve_batch(self, items: Any, signature: str | None = None) -> dict:
        """Approve several proposals with one signature over all of their digests.

        The signature is checked once, over the whole set; then each proposal goes through
        every check a single approval does (claim on the signed digest and nonce, account,
        drift, apply, re-read). Proposals carrying a leak flag are refused here: each needs
        its own decision. One failure doesn't stop the rest; each failed proposal gets a new
        nonce, so the batch signature can never approve it later.
        """
        wanted = batch_items(items)
        if self.require_proof and not self.signers:
            # Passkey decisions are one proposal at a time (the review page confirms each);
            # a batch needs one SSH signature over every digest, and never runs unproven.
            raise PermissionError("batch approval needs an SSH signature (COMMITGUARD_APPROVAL_SIGNERS), "
                                  "which isn't set up here; approve each proposal on the review page")
        self.expire_stale()
        self.signer, self.passkey, self.human_verified = None, None, False
        if self.signers:
            self._signed_by(check_batch(self.signers, wanted, signature or "", self.touch_keys))
        if self.signers and batch_is_spent(self._conn, wanted):
            # A replay: nothing in it can be approved, so refuse it with no side effects at all
            # (no nonce rotation, no audit entry in the signer's name).
            return {"batch": True, "reviewer": self.reviewer, "reviewer_verified": self.verified, "approved": 0,
                    "refused": len(wanted), "results": [
                        {"proposal_id": pid, "state": "refused", "error": self._spent_reason(pid)}
                        for pid in sorted(wanted)]}
        results = []
        try:
            for pid in sorted(wanted):
                try:
                    results.append(self._approve_in_batch(pid, wanted[pid]))
                except Exception as exc:  # one failure must not stop the others
                    results.append({"proposal_id": pid, "state": "refused", "error": str(exc)[:500]})
        finally:
            done = {r["proposal_id"] for r in results if r.get("state") == "approved"}
            # This signature can't be tried again on anything it didn't approve.
            for pid in wanted:
                if pid not in done:
                    rotate_nonce(self._conn, pid)
        approved = sum(1 for r in results if r["state"] == "approved")
        with self._conn:
            audit(self._conn, self.reviewer, "approve_batch",
                  {"proposals": sorted(wanted), "approved": approved,
                   "refused": {r["proposal_id"]: r["error"][:200] for r in results if r["state"] != "approved"},
                   **(self.signer.audit() if self.signer else {})})
        return {"batch": True, "reviewer": self.reviewer, "reviewer_verified": self.verified,
                "approved": approved, "refused": len(results) - approved, "results": results}

    def _spent_reason(self, proposal_id: str) -> str:
        row = self._conn.execute("SELECT state FROM proposals WHERE id = ?", (proposal_id,)).fetchone()
        if row is None:
            return f"proposal {proposal_id} not found"
        if row["state"] != "pending":
            return f"proposal {proposal_id} is {row['state']}, not pending"
        return "this batch signature was already used on it, or it changed since signing; review it again"

    def _approve_in_batch(self, proposal_id: str, signed_digest: str) -> dict:
        pre = self._row(proposal_id)
        if proposal_digest(pre) != signed_digest:
            raise PermissionError("the proposal is not the one in the batch (it changed, or was signed for an "
                                  "earlier attempt); review it again")
        if pre["kind"] == "release":
            return self._approve_release(proposal_id, pre, "batch")
        if pre["leak_sources"]:
            raise PermissionError("this proposal was written after the agent read somewhere more private; it "
                                  "can't be approved in a batch. Review it on its own: commitguard approve "
                                  f"{proposal_id} (with --allow-leak for a new title)")
        return self._approve_row(proposal_id, pre, allow_leak=False)

    def _comment_audience(self, issue_id: str, issue: dict) -> str:
        """Who would see a comment posted on this issue now (same rule as AgentClient)."""
        if issue.get("comment_audience"):
            return str(issue["comment_audience"])
        fn = getattr(self._tracker, "audience", None)
        return fn(issue_id) if fn else PUBLIC

    def _check_same_tracker(self, row: Any) -> None:
        """The issue id doesn't name its host (acme/app#1 exists on github.com and on any
        GitHub Enterprise Server), so the agent's account says where it was filed. A
        reviewer set up for another host or site must never apply it, or reconcile it, there."""
        if not self.principals:
            return  # the local demo tracker has no accounts
        from .jira import is_jira_key
        family = "jira" if is_jira_key(row["issue_id"]) else "github"
        agent_principals = {p for p in (row["agent_principal"] or "").split(",") if p}
        filed = {principal_realm(p) for p in agent_principals if principal_realm(p).split("@")[0] == family}
        here = {principal_realm(p) for p in self.principals if principal_realm(p).split("@")[0] == family}
        if filed != here:
            raise PermissionError(
                f"this proposal was filed on {', '.join(sorted(filed)) or 'another tracker'}, but this reviewer "
                f"is set up for {', '.join(sorted(here)) or 'no tracker of that kind'}; nothing was changed")

    def _self_approval_refused(self) -> str:
        if self.passkey is not None:
            return ("the agent and the reviewer use the same tracker account, and a passkey confirmation doesn't "
                    "unlock approving from one account: a passkey made by software can report user verification "
                    "with no one present. To approve from one account, sign this decision with a FIDO2 security "
                    "key over SSH (its touch is proven in the signature), or with a key listed in "
                    "COMMITGUARD_TOUCH_KEYS, through COMMITGUARD_APPROVAL_SIGNERS. Otherwise give the agent its "
                    "own tracker account.")
        if not self.signers:
            return ("the reviewer token belongs to the same account as the agent's token; "
                    "use a different account to approve")
        key = f" ({self.signer.key_type} {self.signer.fingerprint})" if self.signer else ""
        return ("the agent and the reviewer use the same tracker account, and this signature" + key +
                " doesn't show that a person approved it: an agent on this machine could use a key file, or a key "
                "that doesn't ask for you, as easily as you can. To approve from one account, sign with a FIDO2 "
                "security key (an ed25519-sk or ecdsa-sk key: its touch is proven in the signature), or with a key "
                "that needs Touch ID, a PIN or similar for every signature, listed by its fingerprint in "
                "COMMITGUARD_TOUCH_KEYS. Otherwise give the agent its own tracker account.")

    def _approve_row(self, proposal_id: str, pre: Any, allow_leak: bool) -> dict:
        row = self._claim(proposal_id, "applying", signed_row=pre)
        if pre is not None and proposal_digest(row) != proposal_digest(pre):
            self._release(proposal_id, "proposal changed after signing")
            raise PermissionError("the proposal changed after it was signed")
        agent_principals = {p for p in (row["agent_principal"] or "").split(",") if p}
        if self.principals and not agent_principals:
            # Fail closed: without the agent's account we can't rule out self-approval.
            self._release(proposal_id, "agent account unknown")
            raise PermissionError("this proposal doesn't record which account the agent used, so "
                                  "self-approval can't be ruled out; reject it and let the agent re-propose")
        try:
            self._check_same_tracker(row)
        except PermissionError:
            self._release(proposal_id, "tracker mismatch")
            raise
        solo = None
        if agent_principals & self.principals:
            # Same tracker account. Allowed only when the signature shows a person acted (a
            # FIDO touch) or the key is declared to need one; never on an unsigned decision, and
            # never on a passkey alone (software passkeys can claim user verification).
            solo = self.signer.human_proof if (self.signers and self.signer and self.passkey is None) else None
            if solo is None:
                self._release(proposal_id, "self-approval")
                raise PermissionError(self._self_approval_refused())
        # Signed and passkey reviewers are labelled "name (signed)" / "name (passkey)": compare
        # the bare name too, or this check could never match for them.
        names = {self.reviewer, self.signer.name if self.signer else "", self.passkey.reviewer if self.passkey else ""}
        if row["agent_id"].casefold() in {n.casefold() for n in names if n}:
            self._release(proposal_id, "self-approval")
            raise PermissionError("the reviewer has the agent's name; a named human reviewer is required")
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
        if "comment" in changes and "comment_audience" in before:
            # Where a held comment would land now, worked out as the agent side does.
            try:
                current = {**current, "comment_audience": self._comment_audience(row["issue_id"], current)}
            except Exception as exc:
                self._release(proposal_id, f"could not check where the comment goes: {type(exc).__name__}")
                raise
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
                    self._finalize(proposal_id, row, changes, solo)
            else:
                self._tracker.apply(row["issue_id"], changes, self.reviewer)
                self._verify_landed(row["issue_id"], changes)
                with self._conn:
                    self._finalize(proposal_id, row, changes, solo)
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

    # ----------------------------------------------------------------------- releases
    def approve_by_policy(self, proposal_id: str) -> dict:
        """Static auto-approval (COMMITGUARD_RELEASE_AUTO_APPROVE) for non-production releases,
        after every drift check. Production is never approved here: the hard ceiling below
        refuses it even if the configuration were changed to allow it."""
        from .releases import auto_approve_envs, release_of
        row = self._row(proposal_id)
        if row["kind"] != "release" or release_of(row)["environment"] not in auto_approve_envs():
            raise PermissionError("this release's environment isn't approved by policy; a person must approve it")
        self.signer, self.passkey, self.human_verified = None, None, False
        self.reviewer, self.verified = "policy:auto-approve", False
        return self._approve_release(proposal_id, None, "policy")

    def _approve_release(self, proposal_id: str, pre: Any, method: str) -> dict:
        """Approve one release proposal: claim it, enforce the production ceiling and the
        account rules, re-read GitHub (drift check), then record it as approved for 15 minutes.
        A drift refuses the proposal for good; an unreachable GitHub puts it back to pending."""
        from .release_gate import ReleaseDrift, answer_gates, approval_window, check_drift, refuse
        from .releases import is_production, release_of
        row = self._claim(proposal_id, "applying", signed_row=pre)
        if pre is not None and proposal_digest(row) != proposal_digest(pre):
            self._release(proposal_id, "proposal changed after signing")
            raise PermissionError("the proposal changed after it was signed")
        rel = release_of(row)
        production = bool(rel.get("production", True)) or is_production(rel["environment"])
        if production and method != "single":
            # Hard rule: production is approved by one person deciding on this one release.
            self._release(proposal_id, f"production release refused in a {method} approval")
            raise PermissionError(f"{rel['environment']} is a production environment: its releases are never "
                                  f"approved in a batch or by policy; approve {proposal_id} on its own")
        if production and self.signer is None and self.passkey is None:
            self._release(proposal_id, "production release needs a signed or passkey decision")
            raise PermissionError("production releases need a signed decision (--sign-with) or a passkey "
                                  "confirmation on the review page")
        agent_principals = {p for p in (row["agent_principal"] or "").split(",") if p}
        solo = None
        if rel["requested_by"]["kind"] == "agent" and self.principals and not agent_principals:
            self._release(proposal_id, "agent account unknown")
            raise PermissionError("this release doesn't record which account the agent used; reject it")
        if agent_principals & self.principals:
            solo = self.signer.human_proof if (self.signers and self.signer and self.passkey is None) else None
            if solo is None:
                self._release(proposal_id, "self-approval")
                raise PermissionError(self._self_approval_refused())
        names = {self.reviewer, self.signer.name if self.signer else "", self.passkey.reviewer if self.passkey else ""}
        if row["agent_id"].casefold() in {n.casefold() for n in names if n}:
            self._release(proposal_id, "self-approval")
            raise PermissionError("the reviewer has the requester's name; a named human reviewer is required")
        try:
            gate = self.release_gate()
            check_drift(gate, rel, json.loads(row["before"])["checks"])
        except ReleaseDrift as exc:
            refuse(self._conn, proposal_id, str(exc), self.reviewer, self._releases)
            raise ValueError(f"release refused, nothing was approved: {exc}") from None
        except Exception as exc:
            self._release(proposal_id, f"could not check the release: {type(exc).__name__}")
            raise
        with self._conn:
            cur = self._conn.execute(
                "UPDATE proposals SET state = 'approved', decided_at = ?, approved_until = ? "
                "WHERE id = ? AND state = 'applying'", (now(), approval_window(), proposal_id))
            if cur.rowcount != 1:
                raise RuntimeError("proposal state changed during approval")
            record: dict[str, Any] = {
                "proposal": proposal_id, "kind": "release", "method": method, "ticket": rel.get("ticket"),
                "pull_request": rel.get("pull_request"), "repo": rel["repo"], "sha": rel["sha"],
                "environment": rel["environment"], "production": production, "artifacts": rel["artifacts"],
                "verified_reviewer": self.verified, "human_verified": self.human_verified}
            if self.signer is not None:
                record.update(self.signer.audit())
            if solo:
                record["same_account"] = solo
            audit(self._conn, self.reviewer, "approve", record)
        github = answer_gates(self._conn, proposal_id, "approved",
                              f"Approved in CommitGuard ({proposal_id}) by {self.reviewer}", gate)
        return {"proposal_id": proposal_id, "state": "approved", "kind": "release", "environment": rel["environment"],
                "sha": rel["sha"], "artifacts": rel["artifacts"], "use_within_seconds": 900, "github": github,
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

    def _finalize(self, proposal_id: str, row: sqlite3.Row, changes: dict, solo: str | None = None) -> None:
        cur = self._conn.execute(
            "UPDATE proposals SET state = 'approved', decided_at = ? WHERE id = ? AND state = 'applying'",
            (now(), proposal_id))
        if cur.rowcount != 1:
            raise RuntimeError("proposal state changed during approval")
        record: dict[str, Any] = {"proposal": proposal_id, "issue": row["issue_id"], "changes": changes,
                                  "verified_reviewer": self.verified, "human_verified": self.human_verified}
        if self.signer is not None:
            record.update(self.signer.audit())
        if solo:
            record["same_account"] = solo  # why one account was allowed to approve its agent's change
        audit(self._conn, self.reviewer, "approve", record)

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
        out = {"proposal_id": proposal_id, "state": "rejected", "reviewer": self.reviewer,
               "human_verified": self.human_verified}
        if row["kind"] == "release":
            from .release_gate import answer_gates
            gate = None
            try:
                gate = self.release_gate()
            except (PermissionError, ValueError, OSError):
                pass  # answer_gates records that GitHub couldn't be told
            out["github"] = answer_gates(self._conn, proposal_id, "rejected",
                                         f"Rejected in CommitGuard by {self.reviewer}", gate)
        return out

    def reconcile(self, proposal_id: str) -> dict:
        """For a proposal stuck in 'applying' after a crash: compare the tracker with the change."""
        row = self._conn.execute("SELECT * FROM proposals WHERE id = ?", (proposal_id,)).fetchone()
        if row is None or row["state"] != "applying":
            raise ValueError("only proposals stuck in 'applying' can be reconciled")
        if row["kind"] == "release":
            # Approving a release writes nothing outside CommitGuard before it is recorded, so a
            # release stuck in 'applying' was never approved: it goes back to pending, re-signed.
            self._release(proposal_id, "reconciled: approval didn't finish")
            return {"proposal_id": proposal_id, "state": "pending"}
        self._check_same_tracker(row)  # never judge a proposal by an issue on another host
        changes = json.loads(row["changes"])
        current = self._tracker.get(row["issue_id"]) or {}
        posted = current.get("comments", [])
        landed = {f: (any(approved_comment(c, v) for c in posted) if f == "comment"
                      else field_matches(f, v, current.get(f)))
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
from .jira import (  # noqa: E402
    _API,
    _DC_API,
    _KEY_PATH,
    JIRA_AGENT_ALLOW,
    JIRA_DC_AGENT_ALLOW,
    JiraAgentTracker,
    JiraHTTP,
    jira_status,
)

JIRA_REVIEWER_ALLOW = JIRA_AGENT_ALLOW + [
    ("PUT", re.compile(rf"{_API}/issue/{_KEY_PATH}", re.ASCII)),
    ("GET", re.compile(rf"{_API}/issue/{_KEY_PATH}/transitions", re.ASCII)),
    ("POST", re.compile(rf"{_API}/issue/{_KEY_PATH}/transitions", re.ASCII)),
    ("GET", re.compile(rf"{_API}/myself")),
]

# Jira Data Center: the assignee goes through its own endpoint, which takes a user name
# and documents that a null name unassigns (the edit screen may not include the field).
JIRA_DC_REVIEWER_ALLOW = JIRA_DC_AGENT_ALLOW + [
    ("PUT", re.compile(rf"{_DC_API}/issue/{_KEY_PATH}", re.ASCII)),
    ("PUT", re.compile(rf"{_DC_API}/issue/{_KEY_PATH}/assignee", re.ASCII)),
    ("GET", re.compile(rf"{_DC_API}/issue/{_KEY_PATH}/transitions", re.ASCII)),
    ("POST", re.compile(rf"{_DC_API}/issue/{_KEY_PATH}/transitions", re.ASCII)),
]

_STATUS_CATEGORY = {"open": "new", "in_progress": "indeterminate", "done": "done", "closed": "done"}


class JiraReviewerTracker(JiraAgentTracker):
    def __init__(self, base: str, email: str, token: str, projects: list[str], http_cls=JiraHTTP,
                 flavor: str = "cloud"):
        super().__init__(base, email, token, projects, http_cls, flavor=flavor)
        self._http = self._make_http(http_cls, base, email, token,
                                     JIRA_DC_REVIEWER_ALLOW if self._dc else JIRA_REVIEWER_ALLOW)

    def identity(self) -> str | None:
        """The reviewer is whoever owns the reviewer API token."""
        me = self._http.request("GET", f"{self._api}/myself") or {}
        if self._dc:
            ident = me.get("key") or me.get("name")
            return f"{me.get('displayName') or 'jira-user'} <{ident}>" if ident else None
        if not me.get("accountId"):
            return None
        return f"{me.get('displayName') or 'jira-user'} <{me['accountId']}>"

    def _transition_for(self, key: str, target: str) -> str:
        res = self._http.request("GET", f"{self._api}/issue/{key}/transitions") or {}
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
        assign = "owner" in changes and self._dc
        if "owner" in changes and not self._dc:
            fields["assignee"] = {"accountId": changes["owner"]} if changes["owner"] else None
        # Status first: a workflow can refuse a transition (validators, required screen
        # fields), and if it does, nothing has been written yet.
        steps: list[tuple[str, str, dict]] = []
        if transition:
            steps.append(("POST", f"{self._api}/issue/{key}/transitions", {"transition": {"id": transition}}))
        if fields:
            steps.append(("PUT", f"{self._api}/issue/{key}", {"fields": fields}))
        if assign:
            steps.append(("PUT", f"{self._api}/issue/{key}/assignee", {"name": changes["owner"] or None}))
        for i, (method, path, body) in enumerate(steps):
            try:
                self._http.request(method, path, body)
            except Exception as exc:
                if i > 0:
                    raise ApplyUncertain(f"part of the change reached {key} but a later step failed "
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

    def audience(self, issue_id: str) -> str:
        return self._pick(issue_id).audience(issue_id)

    def apply(self, issue_id: str, changes: dict[str, str], reviewer: str) -> None:
        self._pick(issue_id).apply(issue_id, changes, reviewer)
