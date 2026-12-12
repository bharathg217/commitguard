"""Release proposals: the parts both sides share, and the read-only GitHub reader.

A release proposal asks a person to approve shipping one exact thing to one environment:
repository, commit SHA (and the ref it should still be the head of), artifact digests,
the required checks with their conclusions when it was filed, and who asked. All of that
goes into the proposal's ``changes``, so the proposal digest (and every SSH or passkey
decision over it) covers it.

This module is imported by the MCP server, so it holds nothing that can approve or deploy:
``ReleaseReader`` sends only GET requests (its allowlist has no other method). Approval,
the drift checks and the GitHub deployment-protection-rule callback live in
``release_gate.py``, which the server never imports.
"""

from __future__ import annotations

import json
import os
import re
import sqlite3
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from .trackers import _NAME, GitHubHTTP, GitHubSite, parse_issue_id

RELEASE_TTL_HOURS = 24          # an unreviewed release proposal expires after a day
CLAIM_WINDOW_SECONDS = 900      # an approval must be used (claimed by the deploy) within 15 minutes
MAX_ARTIFACTS = 20
MAX_REQUIRED_CHECKS = 50
MAX_PENDING_RELEASES_PER_REQUESTER = 20
RELEASE_STATES = ("pending", "applying", "approved", "released", "rejected", "refused", "expired")

# Environment names: ASCII letters, digits, '.', '_' and '-' only, so look-alike letters,
# spaces and invisible characters can't make "production" look like another name. GitHub
# compares environment names without case, so CommitGuard stores them lowercased.
_ENV = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", re.ASCII)
_SHA = re.compile(r"[0-9a-f]{40}", re.ASCII)
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}", re.ASCII)
# An OCI-style name (registry/path), lowercase; no '@' and no tag in the last component.
_ARTIFACT_NAME = re.compile(r"[a-z0-9][a-z0-9._/:-]{0,199}", re.ASCII)
_REF = re.compile(r"refs/(?:heads|tags)/(?!.*\.\.)(?!.*//)[A-Za-z0-9._/-]{1,200}", re.ASCII)
_CHECK = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._:/()+-]{0,99}", re.ASCII)
_APP = re.compile(r"[a-z0-9][a-z0-9-]{0,99}", re.ASCII)
_REQUESTER = re.compile(r"[A-Za-z0-9][A-Za-z0-9._@:/#-]{0,99}", re.ASCII)


def _now() -> datetime:
    return datetime.now(UTC)


def iso(t: datetime) -> str:
    return t.isoformat(timespec="seconds")


# --------------------------------------------------------------------------- validation
def environment(value: Any) -> str:
    if not isinstance(value, str) or not _ENV.fullmatch(value):
        raise ValueError("environment names use ASCII letters, digits, '.', '_' and '-' (up to 64), "
                         "with no spaces or other characters")
    return value.lower()


def commit_sha(value: Any) -> str:
    if not isinstance(value, str) or not _SHA.fullmatch(value):
        raise ValueError("a commit SHA is exactly 40 lowercase hex characters")
    return value


def git_ref(value: Any) -> str:
    if not isinstance(value, str) or not _REF.fullmatch(value) or value.endswith(("/", ".lock", ".")):
        raise ValueError("ref must be a full branch or tag ref, like refs/heads/main or refs/tags/v1.2.0")
    return value


def artifact(value: Any) -> dict[str, str]:
    """``sha256:<64 hex>`` or ``NAME@sha256:<64 hex>``. Anything else is refused: other
    algorithms, upper case, spaces, short digests, tags instead of digests, two '@'."""
    if not isinstance(value, str) or len(value) > 280:
        raise ValueError("an artifact is sha256:<64 lowercase hex> or NAME@sha256:<64 lowercase hex>")
    name, at, digest = value.rpartition("@")
    if not _DIGEST.fullmatch(digest):
        raise ValueError(f"not an artifact digest: {value[:90]!r} (use sha256: and 64 lowercase hex characters)")
    if at:
        last = name.rsplit("/", 1)[-1]
        if not _ARTIFACT_NAME.fullmatch(name) or ":" in last or "//" in name or name.endswith("/"):
            raise ValueError(f"not an artifact name: {name[:90]!r} (lowercase registry/path, no tag)")
    return {"name": name if at else "", "digest": digest}


def artifacts(values: Any) -> list[dict[str, str]]:
    if not isinstance(values, list) or not 1 <= len(values) <= MAX_ARTIFACTS:
        raise ValueError(f"give 1 to {MAX_ARTIFACTS} artifact digests")
    out = [artifact(v) for v in values]
    keys = [(a["name"], a["digest"]) for a in out]
    if len(set(keys)) != len(keys):
        raise ValueError("an artifact is listed twice")
    return sorted(out, key=lambda a: (a["name"], a["digest"]))


def check_spec(value: Any) -> dict[str, str]:
    """A required check: ``NAME`` (any app) or ``APP/NAME`` (``github-actions/test``)."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError("a required check is NAME or APP_SLUG/NAME")
    value = value.strip()
    app, sep, name = value.partition("/")
    if sep and _APP.fullmatch(app) and _CHECK.fullmatch(name):
        return {"app": app, "name": name}
    if not _CHECK.fullmatch(value):
        raise ValueError(f"not a check name: {value[:80]!r}")
    return {"app": "", "name": value}


def check_specs(values: Any) -> list[dict[str, str]]:
    if values is None:
        return []
    if not isinstance(values, list) or len(values) > MAX_REQUIRED_CHECKS:
        raise ValueError(f"required checks are a list of up to {MAX_REQUIRED_CHECKS} names")
    seen: dict[tuple[str, str], dict[str, str]] = {}
    for v in values:
        spec = check_spec(v)
        seen[(spec["app"], spec["name"])] = spec
    return [seen[k] for k in sorted(seen)]


def repo_name(value: Any, allowed: set[str]) -> tuple[str, str]:
    if not isinstance(value, str) or not re.fullmatch(rf"{_NAME}/{_NAME}", value, re.ASCII):
        raise ValueError("repo is owner/name")
    owner, repo = value.lower().split("/")
    if f"{owner}/{repo}" not in allowed:
        raise PermissionError(f"{owner}/{repo} is not in this server's repository allowlist")
    return owner, repo


def ticket(value: Any) -> str | None:
    if value in (None, ""):
        return None
    from .jira import is_jira_key
    if isinstance(value, str) and is_jira_key(value.strip()) and len(value.strip()) <= 40:
        return value.strip().upper()
    owner, repo, num = parse_issue_id(str(value))
    return f"{owner}/{repo}#{num}"


def pull_request(value: Any) -> int | None:
    if value in (None, ""):
        return None
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 10**9:
        raise ValueError("pull_request is a pull request number")
    return value


# --------------------------------------------------------------------------- environment policy
def _env_list(var: str) -> set[str]:
    return {environment(e.strip()) for e in os.environ.get(var, "").split(",") if e.strip()}


def non_production() -> set[str]:
    """COMMITGUARD_RELEASE_NONPROD_ENVS: the environments that are NOT production. Every other
    environment is production (fail closed). A name containing "prod" is production whatever
    this says, so "prod-eu" or "preprod" can't be listed by mistake."""
    names = _env_list("COMMITGUARD_RELEASE_NONPROD_ENVS")
    bad = sorted(n for n in names if "prod" in n)
    if bad:
        raise ValueError(f"COMMITGUARD_RELEASE_NONPROD_ENVS can't list {bad}: names containing 'prod' are "
                         "always production")
    return names


def is_production(env: str) -> bool:
    env = environment(env)
    return "prod" in env or env not in non_production()


def auto_approve_envs() -> set[str]:
    """COMMITGUARD_RELEASE_AUTO_APPROVE: non-production environments whose releases are approved
    by policy (after every drift check) without a person. A production environment here is an
    error at start-up: production is never approved without a person."""
    names = _env_list("COMMITGUARD_RELEASE_AUTO_APPROVE")
    prod = sorted(n for n in names if is_production(n))
    if prod:
        raise ValueError(f"COMMITGUARD_RELEASE_AUTO_APPROVE can't list {prod}: production releases always need "
                         "a person (list non-production environments in COMMITGUARD_RELEASE_NONPROD_ENVS)")
    return names


def required_checks_from_env() -> list[dict[str, str]]:
    raw = [c for c in os.environ.get("COMMITGUARD_RELEASE_REQUIRED_CHECKS", "").split(",") if c.strip()]
    return check_specs(raw)


# --------------------------------------------------------------------------- GitHub reads
RELEASE_READ_ALLOW = [
    ("GET", re.compile(r"/user")),
    ("GET", re.compile(rf"/repos/{_NAME}/{_NAME}/commits/[0-9a-f]{{40}}/check-runs", re.ASCII)),
    ("GET", re.compile(rf"/repos/{_NAME}/{_NAME}/commits/[0-9a-f]{{40}}/status", re.ASCII)),
    ("GET", re.compile(rf"/repos/{_NAME}/{_NAME}/git/ref/(?:heads|tags)/[A-Za-z0-9._/-]{{1,200}}", re.ASCII)),
    ("GET", re.compile(rf"/repos/{_NAME}/{_NAME}/git/tags/[0-9a-f]{{40}}", re.ASCII)),
]

GREEN = "success"
MAX_CHECK_PAGES = 10


class ReleaseReader:
    """Reads what a release is checked against. GET only: built on GitHubHTTP with
    RELEASE_READ_ALLOW, which has no other method, so this can't approve or deploy."""

    def __init__(self, site: GitHubSite, repos: set[str], http: GitHubHTTP):
        self.site = site
        self.repos = repos
        self._http = http

    def http_for(self, owner: str, repo: str) -> GitHubHTTP:
        return self._http

    def principal(self) -> str | None:
        try:
            me = self._http.request("GET", "/user") or {}
        except (RuntimeError, PermissionError):
            return None
        login = str(me.get("login") or "").lower()
        return self.site.principal(login) if re.fullmatch(r"[a-z0-9][a-z0-9_.-]{0,99}", login) else None

    def ref_sha(self, owner: str, repo: str, ref: str) -> str | None:
        """The commit a branch or tag points at now (annotated tags are followed once)."""
        http = self.http_for(owner, repo)
        got = http.request("GET", f"/repos/{owner}/{repo}/git/ref/{ref[len('refs/'):]}")
        if not isinstance(got, dict) or not isinstance(got.get("object"), dict):
            return None
        obj = got["object"]
        if obj.get("type") == "tag" and _SHA.fullmatch(str(obj.get("sha", ""))):
            tag = http.request("GET", f"/repos/{owner}/{repo}/git/tags/{obj['sha']}") or {}
            obj = tag.get("object") if isinstance(tag, dict) and isinstance(tag.get("object"), dict) else {}
        sha = str(obj.get("sha", "")) if obj.get("type") == "commit" else ""
        return sha if _SHA.fullmatch(sha) else None

    def checks(self, owner: str, repo: str, sha: str) -> list[dict[str, Any]]:
        """Every check run (newest attempt per app and name) and commit status on ``sha``."""
        http = self.http_for(owner, repo)
        newest: dict[tuple[str, str], dict[str, Any]] = {}
        page = 1
        while True:
            res = http.request("GET", f"/repos/{owner}/{repo}/commits/{sha}/check-runs"
                                      f"?filter=all&per_page=100&page={page}") or {}
            runs = (res.get("check_runs") or []) if isinstance(res, dict) else []
            for run in runs:
                if not isinstance(run, dict) or run.get("head_sha") not in (None, sha):
                    continue
                app = str(((run.get("app") or {}).get("slug")) or "")
                key = (app, str(run.get("name") or ""))
                if key not in newest or int(run.get("id") or 0) > newest[key]["id"]:
                    newest[key] = {"kind": "check_run", "app": app, "name": key[1], "id": int(run.get("id") or 0),
                                   "status": str(run.get("status") or ""),
                                   "conclusion": str(run.get("conclusion") or "")}
            if len(runs) < 100 or page >= MAX_CHECK_PAGES:
                break
            page += 1
        status = http.request("GET", f"/repos/{owner}/{repo}/commits/{sha}/status?per_page=100") or {}
        for st in (status.get("statuses") or []) if isinstance(status, dict) else []:
            if not isinstance(st, dict):
                continue
            key = ("status", str(st.get("context") or ""))
            if key not in newest or int(st.get("id") or 0) > newest[key]["id"]:
                state = str(st.get("state") or "")
                newest[key] = {"kind": "status", "app": "status", "name": key[1], "id": int(st.get("id") or 0),
                               "status": "completed" if state != "pending" else "pending",
                               "conclusion": state if state != "pending" else ""}
        return [newest[k] for k in sorted(newest)]


def evaluate_checks(found: list[dict[str, Any]], required: list[dict[str, str]]) -> list[dict[str, Any]]:
    """The required checks as found on the commit, or ValueError. Every required check must
    exist, be complete and green; and no completed check on the commit may be red (a red
    check that isn't required still means something is wrong with this build). Checks
    still running that aren't required are ignored: the deploy job's own check is one."""
    if not required:
        raise ValueError("no required checks: name at least one (required_checks, or the operator's "
                         "COMMITGUARD_RELEASE_REQUIRED_CHECKS)")
    red = sorted(f"{c['app']}/{c['name']}={c['conclusion']}" for c in found
                 if c["status"] == "completed" and c["conclusion"] not in (GREEN, "neutral", "skipped"))
    if red:
        raise ValueError(f"checks are failing on this commit: {', '.join(red)[:400]}")
    out = []
    for spec in required:
        match = [c for c in found if c["name"] == spec["name"] and (not spec["app"] or c["app"] == spec["app"])]
        if not match:
            raise ValueError(f"required check {spec['app'] + '/' if spec['app'] else ''}{spec['name']} "
                             "isn't on this commit")
        if len(match) > 1:
            apps = sorted(c["app"] for c in match)
            raise ValueError(f"check {spec['name']} comes from more than one app ({', '.join(apps)}); "
                             "name it as APP/NAME")
        c = match[0]
        if c["status"] != "completed" or c["conclusion"] != GREEN:
            raise ValueError(f"required check {c['app']}/{c['name']} is {c['conclusion'] or c['status']}, "
                             "not success")
        out.append({"app": c["app"], "name": c["name"], "id": c["id"], "conclusion": c["conclusion"]})
    return out


# --------------------------------------------------------------------------- filing
def binding(rel: dict[str, Any]) -> tuple:
    """What two proposals must share to be the same release."""
    return (rel["host"], rel["repo"], rel["environment"], rel["sha"], rel.get("ref"),
            json.dumps(rel["artifacts"], sort_keys=True))


def release_of(row: Any) -> dict[str, Any]:
    return json.loads(row["changes"])["release"]


def file_release(conn: sqlite3.Connection, reader: ReleaseReader, *, requester_kind: str, requester: str,
                 repo: str, env: str, sha: str, ref: str | None, artifact_list: list, checks: list | None,
                 rationale: str, evidence: list[str], ticket_id: Any = None, pr: Any = None,
                 principal: str | None = None, run_id: str = "", allow_no_artifacts: bool = False,
                 audit_actor: str | None = None) -> dict[str, Any]:
    """Validate, read the ref and the checks, and file a pending release proposal."""
    from .store import _clean, audit, now
    if requester_kind not in ("agent", "pipeline", "github-deployment") or not _REQUESTER.fullmatch(requester):
        raise ValueError("unknown requester")
    owner, name = repo_name(repo, reader.repos)
    env = environment(env)
    sha = commit_sha(sha)
    ref = git_ref(ref) if ref else None
    arts = artifacts(artifact_list) if (artifact_list or not allow_no_artifacts) else []
    required = check_specs([*(f"{c['app']}/{c['name']}" if c["app"] else c["name"]
                              for c in required_checks_from_env()), *(checks or [])])
    rationale = _clean(rationale, "rationale", 1000)
    if not rationale:
        raise ValueError("a rationale is required")
    if not isinstance(evidence, list) or len(evidence) > 10:
        raise ValueError("give up to 10 pieces of evidence")
    evidence = [_clean(e, "evidence", 300) for e in evidence]
    tid, prn = ticket(ticket_id), pull_request(pr)
    if ref is not None:
        head = reader.ref_sha(owner, name, ref)
        if head != sha:
            raise ValueError(f"{ref} points at {str(head)[:12] or 'nothing'}, not {sha[:12]}: propose the "
                             "commit the ref points at now")
    snapshot = evaluate_checks(reader.checks(owner, name, sha), required)
    rel = {"host": reader.site.host, "repo": f"{owner}/{name}", "environment": env,
           "production": is_production(env), "sha": sha, "ref": ref, "artifacts": arts,
           "required_checks": required, "requested_by": {"kind": requester_kind, "id": requester},
           "ticket": tid, "pull_request": prn}
    pid = f"p_{uuid.uuid4().hex[:10]}"
    created = _now()
    conn.commit()
    conn.execute("BEGIN IMMEDIATE")
    try:
        pending = conn.execute(
            "SELECT COUNT(*) FROM proposals WHERE kind = 'release' AND agent_id = ? AND state IN "
            "('pending', 'applying') AND (expires_at IS NULL OR expires_at >= ?)", (requester, now())).fetchone()[0]
        if pending >= MAX_PENDING_RELEASES_PER_REQUESTER:
            raise ValueError(f"{requester} has {pending} pending release proposals; wait for review")
        conn.execute(
            "INSERT INTO proposals (id, issue_id, agent_id, run_id, changes, before, rationale, evidence,"
            " created_at, expires_at, agent_principal, leak_sources, decision_nonce, kind)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, 'release')",
            (pid, f"release:{reader.site.host}/{owner}/{name}@{env}", requester, run_id or "-",
             json.dumps({"release": rel}, sort_keys=True), json.dumps({"checks": snapshot}, sort_keys=True),
             rationale, json.dumps(evidence), iso(created), iso(created + timedelta(hours=RELEASE_TTL_HOURS)),
             principal, uuid.uuid4().hex))
        audit(conn, audit_actor or f"{requester_kind}:{requester}", "release_proposed",
              {"proposal": pid, "ticket": tid, "pull_request": prn, "repo": rel["repo"], "sha": sha, "ref": ref,
               "environment": env, "production": rel["production"], "artifacts": arts,
               "checks": [f"{c['app']}/{c['name']}" for c in snapshot]})
        conn.commit()
    except BaseException:
        conn.rollback()
        raise
    return {"proposal_id": pid, "state": "pending", "environment": env, "production": rel["production"],
            "sha": sha, "artifacts": arts, "checks": summary_checks(snapshot),
            "expires_in_hours": RELEASE_TTL_HOURS,
            "note": "Queued for human review. Nothing was deployed; a person must approve this exact release."}


def summary_checks(snapshot: list[dict[str, Any]]) -> str:
    green = sum(1 for c in snapshot if c.get("conclusion") == GREEN)
    return f"{green}/{len(snapshot)} required checks success"


def summary(row: dict[str, Any]) -> dict[str, Any]:
    """What a reviewer sees first: machine-derived facts, short forms. Plain data only;
    the page and CLI print it as text."""
    changes = row["changes"] if isinstance(row["changes"], dict) else json.loads(row["changes"])
    before = row["before"] if isinstance(row["before"], dict) else json.loads(row["before"] or "{}")
    rel = changes["release"]
    return {"environment": rel["environment"], "production": bool(rel.get("production", True)),
            "repo": rel["repo"], "host": rel["host"], "sha_short": rel["sha"][:12], "ref": rel.get("ref"),
            "artifacts_short": [(a["name"] + "@" if a["name"] else "") + a["digest"][:19] for a in rel["artifacts"]]
            or ["(no artifact digest recorded: commit-only binding)"],
            "checks": summary_checks(before.get("checks") or []),
            "requested_by": f"{rel['requested_by']['kind']}:{rel['requested_by']['id']}",
            "ticket": rel.get("ticket"), "pull_request": rel.get("pull_request")}


def trail(conn: sqlite3.Connection, key: str) -> list[dict[str, Any]]:
    """The audit chain for a ticket or a release proposal: ticket -> PR and commit -> release
    proposal -> decision -> released (or refused), oldest first."""
    key = (key or "").strip()
    if re.fullmatch(r"p_[0-9a-f]{10}", key, re.ASCII):
        ids = {key}
    else:
        tid = ticket(key)
        ids = {r[0] for r in conn.execute(
            "SELECT json_extract(detail, '$.proposal') FROM audit WHERE action = 'release_proposed' "
            "AND json_extract(detail, '$.ticket') = ?", (tid,))}
    if not ids:
        return []
    marks = ",".join("?" * len(ids))
    rows = conn.execute(f"SELECT at, actor, action, detail FROM audit WHERE json_extract(detail, '$.proposal') "  # noqa: S608
                        f"IN ({marks}) ORDER BY id", sorted(ids))
    return [{"at": r[0], "actor": r[1], "action": r[2], **json.loads(r[3])} for r in rows]
