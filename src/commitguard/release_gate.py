"""The reviewer side of releases. The MCP server never imports this module (a test enforces it).

* ``ReleaseGate`` reads the ref and checks a release is bound to (like ``ReleaseReader``) and,
  with a GitHub App, answers GitHub's custom deployment protection rule for a workflow run.
* ``check_drift`` re-reads GitHub at approval time and again when the deploy claims the
  approval: the ref must still point at the commit, every required check must still be
  green on it, and no check on it may be red.
* ``claim`` is the deploy's last step before it ships: the approval is used once, within
  15 minutes, for exactly the repository, environment, commit and artifact digests approved.
* ``handle_protection_rule`` turns a signed ``deployment_protection_rule`` webhook into a
  release proposal (or links it to one already filed for the same commit and environment).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import sqlite3
import threading
import time
import uuid
from datetime import timedelta
from typing import Any

from .releases import (
    RELEASE_READ_ALLOW,
    ReleaseReader,
    _now,
    artifacts,
    commit_sha,
    environment,
    evaluate_checks,
    git_ref,
    is_production,
    iso,
    release_of,
    repo_name,
)
from .store import audit, now
from .trackers import _NAME, GitHubHTTP, _repo_allowlist, parse_github_api_url

APP_ALLOW = [
    ("GET", re.compile(rf"/repos/{_NAME}/{_NAME}/installation", re.ASCII)),
    ("POST", re.compile(r"/app/installations/[0-9]{1,20}/access_tokens", re.ASCII)),
]
GATE_ALLOW = RELEASE_READ_ALLOW + [
    ("POST", re.compile(rf"/repos/{_NAME}/{_NAME}/actions/runs/[0-9]{{1,20}}/deployment_protection_rule", re.ASCII)),
]
WEBHOOK_MAX_BODY = 256 * 1024


class ReleaseDrift(ValueError):
    """What the release was approved for is no longer true. The proposal is refused for good."""


# --------------------------------------------------------------------------- GitHub App
class GitHubAppAuth:
    """Installation tokens for one GitHub App, one repository at a time (cached until near expiry).
    The installation is looked up by repository with the App's own JWT, never taken from a webhook."""

    def __init__(self, app_id: str, private_key: str, base: str, http_cls=GitHubHTTP):
        if not re.fullmatch(r"[0-9]{1,20}|Iv[0-9A-Za-z.]{1,40}", app_id or ""):
            raise ValueError("COMMITGUARD_GITHUB_APP_ID must be the App's numeric id or client id")
        if "PRIVATE KEY" not in (private_key or ""):
            raise ValueError("the GitHub App private key must be a PEM file")
        self._app_id, self._key, self._base, self._http_cls = app_id, private_key, base, http_cls
        self._tokens: dict[str, tuple[float, str]] = {}
        self._lock = threading.Lock()

    def jwt(self) -> str:
        import jwt  # PyJWT with cryptography: installed with the MCP SDK
        t = int(time.time())
        return jwt.encode({"iat": t - 60, "exp": t + 540, "iss": self._app_id}, self._key, algorithm="RS256")

    def token(self, owner: str, repo: str) -> str:
        key = f"{owner}/{repo}"
        with self._lock:
            cached = self._tokens.get(key)
            if cached and cached[0] > time.time() + 300:
                return cached[1]
        app = self._http_cls(self.jwt(), APP_ALLOW, base=self._base)
        inst = app.request("GET", f"/repos/{owner}/{repo}/installation") or {}
        inst_id = inst.get("id") if isinstance(inst, dict) else None
        if not isinstance(inst_id, int) or isinstance(inst_id, bool):
            raise PermissionError(f"the GitHub App isn't installed on {key}")
        got = app.request("POST", f"/app/installations/{inst_id}/access_tokens", {
            "repositories": [repo],
            "permissions": {"deployments": "write", "actions": "read", "checks": "read", "statuses": "read",
                            "contents": "read"}}) or {}
        tok = got.get("token") if isinstance(got, dict) else None
        if not isinstance(tok, str) or not tok:
            raise RuntimeError("GitHub didn't issue an installation token")
        with self._lock:
            self._tokens[key] = (time.time() + 3000, tok)  # GitHub's tokens last an hour
        return tok


class ReleaseGate(ReleaseReader):
    """Reads with a token (or a GitHub App installation token) and, with an App, reviews
    custom deployment protection rules. Its allowlist adds exactly one write: the review
    callback for a workflow run."""

    def __init__(self, site, repos: set[str], token: str | None = None, app: GitHubAppAuth | None = None,
                 http_cls=GitHubHTTP):
        if not token and app is None:
            raise ValueError("releases need a GitHub App (COMMITGUARD_GITHUB_APP_ID and _KEY_FILE) or a token")
        self.site, self.repos, self._app, self._http_cls = site, repos, app, http_cls
        self._token_http = http_cls(token, RELEASE_READ_ALLOW, base=site.api) if token else None

    @property
    def can_review_deployments(self) -> bool:
        return self._app is not None

    def http_for(self, owner: str, repo: str) -> GitHubHTTP:
        if self._app is not None:
            return self._http_cls(self._app.token(owner, repo), GATE_ALLOW, base=self.site.api)
        assert self._token_http is not None
        return self._token_http

    def review_deployment(self, owner: str, repo: str, run_id: int, env: str, state: str | None,
                          comment: str) -> None:
        """Approve or reject this App's protection rule for one run (state None: a status report)."""
        if self._app is None:
            raise PermissionError("answering deployment protection rules needs a GitHub App")
        if state not in (None, "approved", "rejected"):
            raise ValueError("state is approved or rejected")
        body: dict[str, Any] = {"environment_name": env, "comment": comment[:1024]}
        if state:
            body["state"] = state
        self.http_for(owner, repo).request("POST", f"/repos/{owner}/{repo}/actions/runs/{int(run_id)}"
                                                   "/deployment_protection_rule", body)


def gate_from_env(http_cls=GitHubHTTP) -> ReleaseGate | None:
    """The reviewer side's GitHub access for releases, or None when nothing is configured."""
    site = parse_github_api_url(os.environ.get("COMMITGUARD_GITHUB_API_URL"))
    app_id = os.environ.get("COMMITGUARD_GITHUB_APP_ID", "").strip()
    key_file = os.environ.get("COMMITGUARD_GITHUB_APP_KEY_FILE", "").strip()
    token = os.environ.get("COMMITGUARD_REVIEWER_GITHUB_TOKEN", "").strip() or None
    if not (app_id or key_file or token):
        return None
    repos = _repo_allowlist(os.environ.get("COMMITGUARD_GITHUB_REPOS", "").split(","))
    app = None
    if app_id or key_file:
        if not (app_id and key_file):
            raise ValueError("set both COMMITGUARD_GITHUB_APP_ID and COMMITGUARD_GITHUB_APP_KEY_FILE")
        with open(key_file, encoding="utf-8") as f:
            app = GitHubAppAuth(app_id, f.read(), site.api, http_cls)
    return ReleaseGate(site, repos, token=None if app else token, app=app, http_cls=http_cls)


# --------------------------------------------------------------------------- drift
def check_drift(gate: ReleaseReader, rel: dict[str, Any], snapshot: list[dict[str, Any]]) -> None:
    """ReleaseDrift if anything the release was approved for has changed. Network or API
    errors raise RuntimeError instead (nothing is known to have changed)."""
    if rel["host"] != gate.site.host:
        raise ReleaseDrift(f"this release was filed for {rel['host']}, but this reviewer reads {gate.site.host}")
    try:
        owner, name = repo_name(rel["repo"], gate.repos)
    except PermissionError as exc:
        raise ReleaseDrift(str(exc)) from None
    if rel.get("ref"):
        head = gate.ref_sha(owner, name, rel["ref"])
        if head != rel["sha"]:
            raise ReleaseDrift(f"{rel['ref']} now points at {str(head)[:12] or 'nothing'}, not the approved "
                               f"{rel['sha'][:12]}")
    try:
        now_green = evaluate_checks(gate.checks(owner, name, rel["sha"]), rel["required_checks"])
    except ValueError as exc:
        raise ReleaseDrift(f"checks changed: {exc}") from None
    then = {(c["app"], c["name"]) for c in snapshot}
    if then - {(c["app"], c["name"]) for c in now_green}:
        raise ReleaseDrift("a check the release was approved with is no longer on the commit")


# --------------------------------------------------------------------------- state changes
def refuse(conn: sqlite3.Connection, proposal_id: str, reason: str, actor: str, gate: ReleaseGate | None) -> None:
    """Refused for good: a new nonce (no signature over the old digest works again), state
    'refused', and any waiting GitHub run is rejected."""
    with conn:
        conn.execute("UPDATE proposals SET state = 'refused', decided_at = ?, decision_nonce = ? WHERE id = ? "
                     "AND state IN ('pending', 'applying', 'approved')", (now(), uuid.uuid4().hex, proposal_id))
        audit(conn, actor, "release_refused", {"proposal": proposal_id, "reason": reason[:500]})
    answer_gates(conn, proposal_id, "rejected", f"CommitGuard refused {proposal_id}: {reason}"[:1000], gate)


def answer_gates(conn: sqlite3.Connection, proposal_id: str, state: str, comment: str,
                 gate: ReleaseGate | None) -> list[dict]:
    """Tell GitHub about every run waiting on this proposal. Best effort: a failure is audited
    and reported, and the run keeps waiting (it is never approved by mistake)."""
    rows = list(conn.execute("SELECT * FROM release_gates WHERE proposal_id = ? AND state = 'waiting'",
                             (proposal_id,)))
    out = []
    for g in rows:
        owner, name = g["repo"].split("/")
        try:
            if gate is None or not gate.can_review_deployments:
                raise PermissionError("no GitHub App configured on this reviewer")
            gate.review_deployment(owner, name, g["run_id"], g["environment"], state, comment)
            with conn:
                conn.execute("UPDATE release_gates SET state = ? WHERE run_id = ? AND environment = ?",
                             (state, g["run_id"], g["environment"]))
                audit(conn, "commitguard", "github_deployment_reviewed",
                      {"proposal": proposal_id, "run": g["run_id"], "environment": g["environment"], "state": state})
            out.append({"run_id": g["run_id"], "state": state})
        except Exception as exc:  # noqa: BLE001 - reported and audited; the run stays waiting
            with conn:
                audit(conn, "commitguard", "github_deployment_review_failed",
                      {"proposal": proposal_id, "run": g["run_id"], "error": f"{type(exc).__name__}: {exc}"[:300]})
            out.append({"run_id": g["run_id"], "state": "waiting", "error": f"{type(exc).__name__}: {exc}"[:300]})
    return out


def find_reusable(conn: sqlite3.Connection, rel: dict[str, Any]) -> sqlite3.Row | None:
    """A proposal for exactly this release that is still pending, or approved and unclaimed
    within its window: a re-run of the same pipeline step waits on it instead of filing again."""
    from .releases import binding
    for row in conn.execute("SELECT * FROM proposals WHERE kind = 'release' AND issue_id = ? AND state IN "
                            "('pending', 'approved') ORDER BY created_at DESC",
                            (f"release:{rel['host']}/{rel['repo']}@{rel['environment']}",)):
        if binding(release_of(row)) != binding(rel):
            continue
        if row["state"] == "pending" and (row["expires_at"] or "") >= now():
            return row
        if row["state"] == "approved" and (row["approved_until"] or "") >= now():
            return row
    return None


def claim(conn: sqlite3.Connection, gate: ReleaseGate, proposal_id: str, *, by: str, repo: Any, env: Any,
          sha: Any, artifact_list: Any) -> dict[str, Any]:
    """The deploy's last step: use an approval once, for exactly what was approved, after
    re-reading GitHub. Mismatch or drift refuses the proposal for good."""
    row = conn.execute("SELECT * FROM proposals WHERE id = ? AND kind = 'release'", (proposal_id,)).fetchone()
    if row is None:
        raise LookupError(f"release proposal {proposal_id} not found")
    if row["state"] != "approved":
        raise PermissionError(f"release {proposal_id} is {row['state']}, not approved")
    rel = release_of(row)
    actor = f"pipeline:{by}"
    if (row["approved_until"] or "") < now():
        with conn:
            conn.execute("UPDATE proposals SET state = 'expired' WHERE id = ? AND state = 'approved'", (proposal_id,))
            audit(conn, actor, "release_expired", {"proposal": proposal_id})
        raise PermissionError(f"the approval of {proposal_id} wasn't used within 15 minutes; it expired")
    try:
        asked = {"repo": "/".join(repo_name(repo, gate.repos)), "environment": environment(env),
                 "sha": commit_sha(sha), "artifacts": artifacts(artifact_list) if artifact_list else []}
    except (ValueError, PermissionError) as exc:
        refuse(conn, proposal_id, f"deploy asked with invalid values: {exc}", actor, gate)
        raise ReleaseDrift(f"refused: {exc}") from None
    approved = {k: rel[k] for k in ("repo", "environment", "sha", "artifacts")}
    wrong = sorted(k for k in approved if approved[k] != asked[k])
    if wrong:
        refuse(conn, proposal_id, f"deploy asked for a different {', '.join(wrong)}", actor, gate)
        raise ReleaseDrift(f"refused: the deploy's {', '.join(wrong)} isn't what was approved; the approval is "
                           "withdrawn")
    try:
        check_drift(gate, rel, json.loads(row["before"])["checks"])
    except ReleaseDrift as exc:
        refuse(conn, proposal_id, str(exc), actor, gate)
        raise
    with conn:
        cur = conn.execute("UPDATE proposals SET state = 'released' WHERE id = ? AND state = 'approved'",
                           (proposal_id,))
        if cur.rowcount != 1:
            raise PermissionError(f"release {proposal_id} was claimed by someone else")
        audit(conn, actor, "released", {"proposal": proposal_id, "ticket": rel.get("ticket"),
                                        "pull_request": rel.get("pull_request"), "repo": rel["repo"],
                                        "sha": rel["sha"], "environment": rel["environment"],
                                        "artifacts": rel["artifacts"]})
    return {"proposal_id": proposal_id, "state": "released", "repo": rel["repo"], "environment": rel["environment"],
            "sha": rel["sha"], "ref": rel.get("ref"), "artifacts": rel["artifacts"]}


# --------------------------------------------------------------------------- webhook
def verify_webhook(secret: bytes, body: bytes, header: str | None) -> bool:
    """GitHub's X-Hub-Signature-256: 'sha256=' + hex HMAC-SHA256 of the raw body."""
    if not secret or not header or not header.startswith("sha256=") or len(header) != 71:
        return False
    want = hmac.new(secret, body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(want, header[7:])


def forget_delivery(conn: sqlite3.Connection, body: bytes) -> None:
    """A delivery that failed (GitHub unreachable, say) is forgotten, so GitHub's redelivery works."""
    with conn:
        conn.execute("DELETE FROM webhook_deliveries WHERE body_sha256 = ?", (hashlib.sha256(body).hexdigest(),))


def first_delivery(conn: sqlite3.Connection, delivery: str, body: bytes) -> bool:
    """False for a delivery seen before: the same delivery id, or the same body under a new id
    (the signature covers only the body, so a captured request can be resent with any id)."""
    if not re.fullmatch(r"[A-Za-z0-9-]{1,100}", delivery or ""):
        delivery = "body-" + hashlib.sha256(body).hexdigest()
    try:
        with conn:
            conn.execute("INSERT INTO webhook_deliveries (delivery, body_sha256, at) VALUES (?, ?, ?)",
                         (delivery, hashlib.sha256(body).hexdigest(), now()))
        return True
    except sqlite3.IntegrityError:
        return False


def _callback_run(gate: ReleaseGate, url: Any, owner: str, repo: str) -> int:
    """The run id, from a deployment_callback_url that must be exactly GitHub's review URL for
    this repository on the configured host (the token is never sent anywhere it names)."""
    m = re.fullmatch(rf"{re.escape(gate.site.api)}/repos/({_NAME})/({_NAME})/actions/runs/([0-9]{{1,20}})"
                     r"/deployment_protection_rule", str(url or ""), re.ASCII)
    if not m or f"{m[1]}/{m[2]}".lower() != f"{owner}/{repo}":
        raise PermissionError("deployment_callback_url isn't this repository's review URL on the configured host")
    return int(m[3])


def handle_protection_rule(conn: sqlite3.Connection, gate: ReleaseGate, payload: Any, approve_by_policy=None) -> dict:
    """A verified deployment_protection_rule 'requested' event: link it to a pending proposal
    for the same commit and environment, or file one; a filing that fails rejects the run."""
    from .releases import file_release
    if not isinstance(payload, dict) or payload.get("action") != "requested":
        return {"ignored": "not a requested deployment_protection_rule event"}
    full = (payload.get("repository") or {}).get("full_name") if isinstance(payload.get("repository"), dict) else None
    owner, name = repo_name(full, gate.repos)
    run_id = _callback_run(gate, payload.get("deployment_callback_url"), owner, name)
    env = environment(payload.get("environment"))
    github_env = str(payload.get("environment"))  # validated above; GitHub's own spelling, for its callback
    sha = commit_sha(payload.get("sha"))
    raw_ref = payload.get("ref")
    ref = git_ref(raw_ref) if isinstance(raw_ref, str) and raw_ref.startswith("refs/") else None
    sender = (payload.get("sender") or {}).get("login") if isinstance(payload.get("sender"), dict) else None
    requester = f"github:{sender}" if isinstance(sender, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,60}",
                                                                              sender) else "github-deployment"
    issue_key = f"release:{gate.site.host}/{owner}/{name}@{env}"
    linked = None
    for row in conn.execute("SELECT * FROM proposals WHERE kind = 'release' AND issue_id = ? AND state = 'pending' "
                            "AND expires_at >= ? ORDER BY created_at DESC", (issue_key, now())):
        rel = release_of(row)
        taken = conn.execute("SELECT 1 FROM release_gates WHERE proposal_id = ?", (row["id"],)).fetchone()
        # Only a proposal the pipeline itself filed (with the digests it built) speaks for this run.
        # An agent's proposal names artifacts the run may not build, so it is never attached to one.
        if rel["requested_by"]["kind"] == "pipeline" and rel["sha"] == sha and not taken \
                and (ref is None or rel.get("ref") in (None, ref)):
            linked = row["id"]
            break
    if linked is None:
        try:
            filed = file_release(conn, gate, requester_kind="github-deployment", requester=requester,
                                 repo=f"{owner}/{name}", env=env, sha=sha, ref=ref, artifact_list=[], checks=None,
                                 rationale=f"GitHub Actions run {run_id} is waiting to deploy {sha[:12]} to {env} "
                                           f"(started by {requester}).",
                                 evidence=[f"{gate.site.host}/{owner}/{name}/actions/runs/{run_id}"],
                                 run_id=str(run_id), allow_no_artifacts=True, audit_actor="github-webhook")
        except (ValueError, PermissionError) as exc:
            gate.review_deployment(owner, name, run_id, github_env, "rejected",
                                   f"CommitGuard couldn't file this release: {exc}"[:1000])
            with conn:
                audit(conn, "github-webhook", "github_deployment_reviewed",
                      {"run": run_id, "environment": env, "state": "rejected", "reason": str(exc)[:300]})
            return {"rejected": str(exc)[:300], "run_id": run_id}
        linked = filed["proposal_id"]
    try:
        with conn:
            conn.execute("INSERT INTO release_gates (run_id, environment, proposal_id, repo, sha, state, created_at) "
                         "VALUES (?, ?, ?, ?, ?, 'waiting', ?) ON CONFLICT(run_id, environment) DO UPDATE SET "
                         "proposal_id = excluded.proposal_id, sha = excluded.sha, state = 'waiting'",
                         (run_id, github_env, linked, f"{owner}/{name}", sha, now()))
            audit(conn, "github-webhook", "github_deployment_waiting",
                  {"proposal": linked, "run": run_id, "environment": env, "sha": sha})
    except sqlite3.IntegrityError:
        # Another run was linked to that proposal at the same moment: one proposal answers one run.
        raise RuntimeError("another run was just linked to the same proposal; redeliver this webhook") from None
    try:
        gate.review_deployment(owner, name, run_id, github_env, None,
                               f"Waiting for a person to approve CommitGuard release proposal {linked}.")
    except Exception:  # noqa: BLE001, S110 - a status report is informational only
        pass
    result: dict[str, Any] = {"proposal_id": linked, "run_id": run_id, "state": "waiting"}
    if approve_by_policy is not None and not is_production(env):
        result["policy"] = approve_by_policy(linked)
    return result


def approval_window() -> str:
    from .releases import CLAIM_WINDOW_SECONDS
    return iso(_now() + timedelta(seconds=CLAIM_WINDOW_SECONDS))


