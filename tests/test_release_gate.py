"""Release gate: one person's approval ships exactly one checked release.

Everything here runs against a stateful fake of the GitHub REST API (refs, check runs,
commit statuses, GitHub App installation tokens and the custom deployment protection rule
callback), modelled on GitHub's documentation. It is not tested against live GitHub.
"""

import asyncio
import hashlib
import hmac
import json
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import httpx2
import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from commitguard import cli, releases
from commitguard.release_gate import (
    GATE_ALLOW,
    GitHubAppAuth,
    ReleaseDrift,
    ReleaseGate,
    claim,
    gate_from_env,
    verify_webhook,
)
from commitguard.releases import RELEASE_READ_ALLOW, ReleaseReader
from commitguard.review import (
    ReviewerClient,
    SqliteReviewerTracker,
    VerifiedDecision,
    batch_items,
    sign_batch,
    sign_decision,
)
from commitguard.review_server import review_app
from commitguard.runlog import RunLog
from commitguard.server import build_server
from commitguard.store import AgentClient, connect
from commitguard.trackers import GitHubAgentTracker, GitHubHTTP, SqliteAgentTracker, parse_github_api_url

API = "https://api.github.com"
APP_ID = "12345"
SHA1, SHA2 = "a" * 40, "b" * 40
D1, D2 = "sha256:" + "1" * 64, "sha256:" + "2" * 64
IMAGE = f"ghcr.io/acme/app@{D1}"
SITE = parse_github_api_url(API)
PIPELINE_KEY = "cgp_pipeline_key_for_tests"
SECRET = b"webhook-secret-for-tests-0123456789"
ORIGIN = "http://broker"


def run(i, name, sha=SHA1, conclusion="success", status="completed", app="github-actions"):
    return {"id": i, "name": name, "head_sha": sha, "status": status, "conclusion": conclusion if
            status == "completed" else None, "app": {"slug": app}}


class FakeGitHub:
    """The GitHub REST API as CommitGuard's release gate uses it, with state."""

    def __init__(self, public_key):
        self.public_key = public_key
        self.refs = {("acme/app", "heads/main"): ("commit", SHA1)}
        self.tag_objects = {}
        self.runs = {SHA1: [run(1, "build"), run(2, "test")]}
        self.statuses = {}
        self.installed = {"acme/app": 77}
        self.tokens = {}       # installation token -> repo
        self.reviews = []      # (repo, run_id, body, token)
        self.log = []
        self.down = False
        self.callback_fails = False

    def _jwt_ok(self, token):
        try:
            claims = jwt.decode(token, self.public_key, algorithms=["RS256"])
        except jwt.PyJWTError:
            return False
        return claims.get("iss") == APP_ID

    def handle(self, token, method, path, body):
        self.log.append((method, path, token))
        if self.down:
            raise RuntimeError("GitHub unreachable")
        bare, _, query = path.partition("?")
        if bare == "/user":
            return {"login": {"agent-token": "agent-bot", "reviewer-token": "bharath"}.get(token, "someone")}
        m = re.fullmatch(r"/repos/([^/]+/[^/]+)/installation", bare)
        if m:
            assert self._jwt_ok(token), "installation lookups need the App's JWT"
            return {"id": self.installed[m[1]]} if m[1] in self.installed else None
        m = re.fullmatch(r"/app/installations/(\d+)/access_tokens", bare)
        if m:
            assert method == "POST" and self._jwt_ok(token)
            repo = next(r for r, i in self.installed.items() if i == int(m[1]))
            assert body["repositories"] == [repo.split("/")[1]]
            tok = f"ghs_{len(self.tokens) + 1}"
            self.tokens[tok] = repo
            return {"token": tok, "expires_at": "2099-01-01T00:00:00Z"}
        m = re.fullmatch(r"/repos/([^/]+/[^/]+)(?:/(.*))?", bare)
        assert m, path
        repo, rest = m[1], m[2] or ""
        if token.startswith("ghs_"):
            assert self.tokens.get(token) == repo, "an installation token is used only for its repository"
        else:
            assert token in ("agent-token", "reviewer-token"), "unknown token"
        if rest == "" and method == "GET":
            return {"private": True, "visibility": "private"}
        m = re.fullmatch(r"git/ref/(.+)", rest)
        if m:
            found = self.refs.get((repo, m[1]))
            return {"object": {"type": found[0], "sha": found[1]}} if found else None
        m = re.fullmatch(r"git/tags/([0-9a-f]{40})", rest)
        if m:
            return {"object": {"type": "commit", "sha": self.tag_objects[m[1]]}} if m[1] in self.tag_objects else None
        m = re.fullmatch(r"commits/([0-9a-f]{40})/check-runs", rest)
        if m:
            page = int(re.search(r"(?:^|&)page=(\d+)", query)[1])
            runs = [r for r in self.runs.get(m[1], []) if r["head_sha"] == m[1]]
            return {"total_count": len(runs), "check_runs": runs[(page - 1) * 100: page * 100]}
        m = re.fullmatch(r"commits/([0-9a-f]{40})/status", rest)
        if m:
            return {"state": "success", "statuses": self.statuses.get(m[1], [])}
        m = re.fullmatch(r"actions/runs/(\d+)/deployment_protection_rule", rest)
        if m:
            assert method == "POST" and token.startswith("ghs_"), "only an installation token can review"
            if self.callback_fails:
                raise RuntimeError("GitHub API 502")
            self.reviews.append((repo, int(m[1]), body, token))
            return None
        raise AssertionError(f"unexpected {method} {path}")


class FakeHTTP(GitHubHTTP):
    """GitHubHTTP's allowlist check, then the fake instead of the network."""

    gh: FakeGitHub = None

    def request(self, method, path, body=None):
        if not self._allowed(method, path.split("?", 1)[0]):
            raise PermissionError(f"CommitGuard blocks {method} {path.split('?', 1)[0]} for this client")
        return FakeHTTP.gh.handle(self._token, method, path, body)


def keypair(tmp_path, name):
    key = tmp_path / name
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", name, "-f", str(key)], check=True)
    return str(key), (tmp_path / f"{name}.pub").read_text().strip()


def audits(conn, action):
    return [json.loads(r[0]) for r in conn.execute("SELECT detail FROM audit WHERE action = ? ORDER BY id", (action,))]


@pytest.fixture
def env(tmp_path, monkeypatch):
    for var in ("COMMITGUARD_RELEASE_NONPROD_ENVS", "COMMITGUARD_RELEASE_AUTO_APPROVE",
                "COMMITGUARD_RELEASE_REQUIRED_CHECKS", "COMMITGUARD_APPROVAL_SIGNERS", "COMMITGUARD_GITHUB_APP_ID",
                "COMMITGUARD_GITHUB_APP_KEY_FILE", "COMMITGUARD_REVIEWER_GITHUB_TOKEN", "COMMITGUARD_PIPELINE_KEYS",
                "COMMITGUARD_GITHUB_WEBHOOK_SECRET", "COMMITGUARD_GITHUB_WEBHOOK_SECRET_FILE", "GITHUB_OUTPUT"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("COMMITGUARD_RELEASE_NONPROD_ENVS", "staging,dev")
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption()).decode()
    FakeHTTP.gh = gh = FakeGitHub(private.public_key())
    db = tmp_path / "q.db"
    conn = connect(db)
    gate = ReleaseGate(SITE, {"acme/app"}, app=GitHubAppAuth(APP_ID, pem, API, FakeHTTP), http_cls=FakeHTTP)
    reader = ReleaseReader(SITE, {"acme/app"}, FakeHTTP("agent-token", RELEASE_READ_ALLOW, base=API))
    agent = AgentClient(conn, SqliteAgentTracker(conn), "bot", releases=reader)
    return SimpleNamespace(tmp=tmp_path, db=db, conn=conn, gh=gh, gate=gate, reader=reader, agent=agent, pem=pem)


def propose(e, environment="production", sha=SHA1, arts=None, **kw):
    kw.setdefault("ref", "refs/heads/main")
    return e.agent.propose_release("acme/app", environment, sha, kw.pop("ref"), arts or [IMAGE],
                                   "Ships the login fix.", ["acme/app#9"], required_checks=kw.pop("checks", ["build",
                                   "test"]), ticket=kw.pop("ticket", "ENG-12"), pull_request=kw.pop("pr", 9),
                                   **kw)["proposal_id"]


def reviewer(e, **kw):
    kw.setdefault("releases", e.gate)
    return ReviewerClient(e.conn, SqliteReviewerTracker(e.conn), kw.pop("name", "bharath"), **kw)


def passkey_approve(e, pid, decision="approve"):
    r = reviewer(e, require_proof=True)
    proof = VerifiedDecision("bharath", "passkey", decision, pid, r.digest(pid), True)
    if decision == "approve":
        return r.approve(pid, proof=proof)
    return r.reject(pid, "no", proof=proof)


def state(e, pid):
    return e.conn.execute("SELECT state FROM proposals WHERE id = ?", (pid,)).fetchone()[0]


def nonce(e, pid):
    return e.conn.execute("SELECT decision_nonce FROM proposals WHERE id = ?", (pid,)).fetchone()[0]


def do_claim(e, pid, **kw):
    args = {"by": "deploy", "repo": "acme/app", "env": "production", "sha": SHA1, "artifact_list": [IMAGE]}
    args.update(kw)
    return claim(e.conn, e.gate, pid, **args)


# --------------------------------------------------------------------------- the happy path
def test_one_approval_ships_exactly_the_checked_release_once(env):
    pid = propose(env)
    row = env.conn.execute("SELECT * FROM proposals WHERE id = ?", (pid,)).fetchone()
    assert row["kind"] == "release" and row["state"] == "pending"
    rel = json.loads(row["changes"])["release"]
    assert rel["environment"] == "production" and rel["production"] and rel["sha"] == SHA1
    assert rel["artifacts"] == [{"name": "ghcr.io/acme/app", "digest": D1}]
    assert {c["name"] for c in json.loads(row["before"])["checks"]} == {"build", "test"}
    assert not [x for x in env.gh.log if x[0] != "GET"], "filing writes nothing to GitHub"
    res = passkey_approve(env, pid)
    assert res["state"] == "approved" and res["use_within_seconds"] == 900
    out = do_claim(env, pid)
    assert out["state"] == "released" and out["sha"] == SHA1 and out["artifacts"][0]["digest"] == D1
    with pytest.raises(PermissionError, match="released, not approved"):
        do_claim(env, pid)


def test_the_digest_covers_every_bound_field(env):
    pid = propose(env)
    r = reviewer(env, require_proof=True)
    before = r.digest(pid)
    proof = VerifiedDecision("bharath", "passkey", "approve", pid, before, True)
    rel_row = env.conn.execute("SELECT changes FROM proposals WHERE id = ?", (pid,)).fetchone()[0]
    swapped = rel_row.replace(D1, D2)
    env.conn.execute("UPDATE proposals SET changes = ? WHERE id = ?", (swapped, pid))
    env.conn.commit()
    assert r.digest(pid) != before
    with pytest.raises(PermissionError, match="does not match"):
        r.approve(pid, proof=proof)
    assert state(env, pid) == "pending"


def test_audit_links_ticket_pr_commit_release_and_decision(env):
    pid = propose(env)
    passkey_approve(env, pid)
    do_claim(env, pid)
    chain = releases.trail(env.conn, "ENG-12")
    assert [c["action"] for c in chain] == ["release_proposed", "approve", "released"]
    assert chain[0]["ticket"] == "ENG-12" and chain[0]["pull_request"] == 9 and chain[0]["sha"] == SHA1
    assert chain[1]["proposal"] == pid and chain[1]["kind"] == "release" and chain[1]["human_verified"]
    assert releases.trail(env.conn, pid) == chain
    assert releases.trail(env.conn, "ENG-999") == []


# --------------------------------------------------------------------------- attacks after approval
def test_build_swapped_after_approval_is_refused_for_good(env):
    pid = propose(env)
    passkey_approve(env, pid)
    old = nonce(env, pid)
    with pytest.raises(ReleaseDrift, match="artifacts"):
        do_claim(env, pid, artifact_list=[f"ghcr.io/acme/app@{D2}"])
    assert state(env, pid) == "refused" and nonce(env, pid) != old
    with pytest.raises(PermissionError, match="refused"):
        do_claim(env, pid)  # the right digest afterwards doesn't bring it back


def test_new_commit_pushed_after_approval_is_refused(env):
    pid = propose(env)
    passkey_approve(env, pid)
    env.gh.refs[("acme/app", "heads/main")] = ("commit", SHA2)
    with pytest.raises(ReleaseDrift, match="now points at bbbbbbbbbbbb"):
        do_claim(env, pid)
    assert state(env, pid) == "refused"
    assert audits(env.conn, "release_refused")[0]["proposal"] == pid


def test_new_commit_pushed_before_approval_refuses_the_approval(env):
    pid = propose(env)
    env.gh.refs[("acme/app", "heads/main")] = ("commit", SHA2)
    old = nonce(env, pid)
    with pytest.raises(ValueError, match="release refused"):
        passkey_approve(env, pid)
    assert state(env, pid) == "refused" and nonce(env, pid) != old


@pytest.mark.parametrize("change", ["red", "rerun_running", "gone", "other_red", "rerun_red_later"])
def test_a_check_turning_red_after_approval_is_refused(env, change):
    pid = propose(env)
    passkey_approve(env, pid)
    runs = env.gh.runs[SHA1]
    if change == "red":
        runs.append(run(3, "test", conclusion="failure"))           # a re-run that failed
    elif change == "rerun_running":
        runs.append(run(3, "test", status="in_progress"))           # a re-run still going
    elif change == "gone":
        env.gh.runs[SHA1] = [r for r in runs if r["name"] != "test"]
    elif change == "other_red":
        runs.append(run(3, "lint", conclusion="failure"))           # not required, but red
    else:
        runs.append(run(3, "test", conclusion="cancelled"))
    with pytest.raises(ReleaseDrift):
        do_claim(env, pid)
    assert state(env, pid) == "refused"


def test_a_lookalike_check_from_another_app_is_not_the_required_one(env):
    env.gh.runs[SHA1] = [run(1, "build"), run(2, "test", app="evil-app")]
    with pytest.raises(ValueError, match="github-actions/test isn't on this commit"):
        propose(env, checks=["github-actions/build", "github-actions/test"])
    env.gh.runs[SHA1].append(run(3, "test"))
    with pytest.raises(ValueError, match="more than one app"):
        propose(env)  # a bare name that two apps report is ambiguous
    assert propose(env, checks=["github-actions/build", "github-actions/test"])


def test_approval_expires_if_not_claimed_within_15_minutes(env):
    pid = propose(env)
    passkey_approve(env, pid)
    env.conn.execute("UPDATE proposals SET approved_until = '2000-01-01T00:00:00+00:00' WHERE id = ?", (pid,))
    env.conn.commit()
    with pytest.raises(PermissionError, match="expired"):
        do_claim(env, pid)
    assert state(env, pid) == "expired"


def test_staging_approval_is_never_production(env):
    pid = propose(env, environment="staging")
    reviewer(env).approve(pid)  # non-production: a reviewer without a signature may approve
    with pytest.raises(ReleaseDrift, match="environment"):
        do_claim(env, pid, env="production")
    assert state(env, pid) == "refused"


@pytest.mark.parametrize("asked", [
    {"env": "Production"},  # same environment for GitHub (names ignore case)
])
def test_environment_case_is_one_name(env, asked):
    pid = propose(env, environment="PRODUCTION")
    passkey_approve(env, pid)
    assert do_claim(env, pid, **asked)["environment"] == "production"


@pytest.mark.parametrize("name", ["prоduction", "production ", " production", "prod​uction",
                                  "production\n", "prod/eu", "", "x" * 65, "-prod"])
def test_environment_name_tricks_are_refused(env, name):
    with pytest.raises(ValueError, match="environment names"):
        propose(env, environment=name)


def test_production_is_the_default_and_prod_names_are_always_production(env, monkeypatch):
    assert releases.is_production("eu-west") and not releases.is_production("Staging")
    assert releases.is_production("prod-eu") and releases.is_production("preprod")
    monkeypatch.setenv("COMMITGUARD_RELEASE_NONPROD_ENVS", "staging,preprod")
    with pytest.raises(ValueError, match="always production"):
        releases.non_production()


@pytest.mark.parametrize("bad", [
    "sha256:" + "A" * 64, "sha256:" + "1" * 63, "sha256:" + "1" * 65, "sha512:" + "1" * 128, "SHA256:" + "1" * 64,
    " sha256:" + "1" * 64, "sha256: " + "1" * 64, "sha256:" + "1" * 64 + "\n", "1" * 64,
    "ghcr.io/acme/app:latest", "ghcr.io/acme/app:v1@sha256:" + "1" * 64, "GHCR.io/app@sha256:" + "1" * 64,
    "a@b@sha256:" + "1" * 64, "ghcr.io//app@sha256:" + "1" * 64, "@sha256:" + "1" * 64,
    "sha256:" + "１" * 64, 7, None,
])
def test_digest_format_tricks_are_refused(env, bad):
    with pytest.raises(ValueError):
        propose(env, arts=[bad])


def test_artifact_lists_are_canonical(env):
    assert releases.artifacts([D2, IMAGE, D1]) == [{"name": "", "digest": D1}, {"name": "", "digest": D2},
                                                  {"name": "ghcr.io/acme/app", "digest": D1}]
    assert releases.artifact(f"localhost:5000/team/app@{D1}")["name"] == "localhost:5000/team/app"
    with pytest.raises(ValueError, match="twice"):
        releases.artifacts([D1, D1])
    with pytest.raises(ValueError):
        releases.artifacts([])


@pytest.mark.parametrize("bad", ["main", "refs/heads/../x", "refs/pull/1/merge", "refs/heads/a//b", "refs/heads/x.lock",
                                 "refs/heads/", "refs/tags/v1 "])
def test_ref_tricks_are_refused(env, bad):
    with pytest.raises(ValueError, match="ref must be"):
        propose(env, ref=bad)


def test_filing_needs_the_ref_at_the_sha_and_green_required_checks(env):
    with pytest.raises(ValueError, match="points at aaaaaaaaaaaa, not bbbbbbbbbbbb"):
        propose(env, sha=SHA2)
    env.gh.runs[SHA1].append(run(5, "test", conclusion="failure"))
    with pytest.raises(ValueError, match="failing"):
        propose(env)
    env.gh.runs[SHA1] = [run(1, "build"), run(2, "test", status="queued")]
    with pytest.raises(ValueError, match="is queued"):
        propose(env)
    with pytest.raises(ValueError, match="isn't on this commit"):
        propose(env, checks=["deploy-smoke"])
    with pytest.raises(ValueError, match="no required checks"):
        propose(env, checks=[])
    with pytest.raises(PermissionError, match="allowlist"):
        env.agent.propose_release("acme/other", "production", SHA1, None, [D1], "x", [], ["build"])
    assert env.conn.execute("SELECT COUNT(*) FROM proposals").fetchone()[0] == 0


def test_operator_required_checks_are_added_to_the_agents(env, monkeypatch):
    monkeypatch.setenv("COMMITGUARD_RELEASE_REQUIRED_CHECKS", "github-actions/build,security-scan")
    with pytest.raises(ValueError, match="security-scan isn't on this commit"):
        propose(env, checks=["test"])  # the agent can't leave out what the operator requires
    env.gh.statuses[SHA1] = [{"id": 9, "context": "security-scan", "state": "success"}]
    pid = propose(env, checks=["test"])
    snap = json.loads(env.conn.execute("SELECT before FROM proposals WHERE id = ?", (pid,)).fetchone()[0])
    assert {(c["app"], c["name"]) for c in snap["checks"]} == {("github-actions", "build"),
                                                              ("github-actions", "test"), ("status", "security-scan")}
    passkey_approve(env, pid)
    env.gh.statuses[SHA1].append({"id": 10, "context": "security-scan", "state": "failure"})
    with pytest.raises(ReleaseDrift):
        do_claim(env, pid)


def test_annotated_tags_are_followed_and_a_moved_tag_is_refused(env):
    env.gh.refs[("acme/app", "tags/v1.0.0")] = ("tag", "c" * 40)
    env.gh.tag_objects["c" * 40] = SHA1
    pid = propose(env, ref="refs/tags/v1.0.0")
    passkey_approve(env, pid)
    env.gh.tag_objects["c" * 40] = SHA2  # the tag now names another commit
    with pytest.raises(ReleaseDrift, match="refs/tags/v1.0.0"):
        do_claim(env, pid)


def test_many_check_runs_are_paged(env):
    env.gh.runs[SHA1] = [run(i, f"job-{i}") for i in range(1, 151)]
    pid = propose(env, checks=["job-150"])
    assert pid
    paged = [p for m, p, _ in env.gh.log if "check-runs" in p]
    assert any("page=2" in p for p in paged)


# --------------------------------------------------------------------------- who may approve, and how
def test_production_needs_a_signed_or_passkey_decision(env):
    pid = propose(env)
    with pytest.raises(PermissionError, match="production releases need a signed decision"):
        reviewer(env).approve(pid)
    assert state(env, pid) == "pending"


def test_allow_leak_never_applies_to_a_release(env):
    pid = propose(env, environment="staging")
    with pytest.raises(PermissionError, match="allow-leak"):
        reviewer(env).approve(pid, allow_leak=True)


@pytest.mark.skipif(not shutil.which("ssh-keygen"), reason="needs OpenSSH ssh-keygen")
def test_production_is_never_batch_approved_even_with_a_valid_signature(env, monkeypatch):
    key, pub = keypair(env.tmp, "human")
    signers = env.tmp / "allowed_signers"
    signers.write_text(f"bharath {pub}\n")
    prod = propose(env)
    stage = propose(env, environment="staging")
    r = reviewer(env, signers=str(signers))
    items = batch_items({prod: r.digest(prod), stage: r.digest(stage)})
    res = r.approve_batch(items, signature=sign_batch(items, key))
    by_id = {x["proposal_id"]: x for x in res["results"]}
    assert by_id[stage]["state"] == "approved"
    assert by_id[prod]["state"] == "refused" and "never approved in a batch" in by_id[prod]["error"]
    assert state(env, prod) == "pending"
    # A signed single decision on the same production release is fine.
    sig = sign_decision("approve", prod, r.digest(prod), key)
    assert r.approve(prod, signature=sig)["state"] == "approved"


def test_production_is_never_approved_by_policy(env, monkeypatch):
    monkeypatch.setenv("COMMITGUARD_RELEASE_AUTO_APPROVE", "production")
    with pytest.raises(ValueError, match="always need"):
        releases.auto_approve_envs()
    with pytest.raises(SystemExit, match="always need"):
        review_app(str(env.db), SqliteReviewerTracker, "", passkeys=SimpleNamespace(origin="http://x", secure=False),
                   releases=env.gate, webhook_secret=None, pipeline_keys={})
    # Even if the configuration check were bypassed, the approval itself refuses production.
    monkeypatch.setattr(releases, "auto_approve_envs", lambda: {"production"})
    pid = propose(env)
    with pytest.raises(PermissionError, match="never approved in a batch or by policy"):
        reviewer(env, name="anyone").approve_by_policy(pid)
    assert state(env, pid) == "pending"


def test_policy_approves_listed_non_production_environments_after_the_drift_check(env, monkeypatch):
    monkeypatch.setenv("COMMITGUARD_RELEASE_AUTO_APPROVE", "staging")
    pid = propose(env, environment="staging")
    with pytest.raises(PermissionError, match="isn't approved by policy"):
        reviewer(env).approve_by_policy(propose(env, environment="dev"))
    env.gh.runs[SHA1].append(run(9, "test", conclusion="failure"))
    with pytest.raises(ValueError, match="release refused"):
        reviewer(env).approve_by_policy(pid)
    env.gh.runs[SHA1].pop()
    pid = propose(env, environment="staging")
    out = reviewer(env).approve_by_policy(pid)
    assert out["state"] == "approved" and out["reviewer"] == "policy:auto-approve"
    assert audits(env.conn, "approve")[-1]["method"] == "policy"


def test_agent_cannot_approve_its_own_release_from_the_same_account(env):
    agent = AgentClient(env.conn, GitHubAgentTracker("agent-token", ["acme/app"], http_cls=FakeHTTP), "bot",
                        releases=env.reader)
    pid = agent.propose_release("acme/app", "production", SHA1, "refs/heads/main", [D1], "ship", [], ["build"])[
        "proposal_id"]
    from commitguard.review import GitHubReviewerTracker
    same = GitHubReviewerTracker("agent-token", ["acme/app"], http_cls=FakeHTTP)
    r = ReviewerClient(env.conn, same, "x", require_proof=True, releases=env.gate)
    proof = VerifiedDecision("bharath", "passkey", "approve", pid, r.digest(pid), True)
    with pytest.raises(PermissionError, match="same tracker account"):
        r.approve(pid, proof=proof)
    other = ReviewerClient(env.conn, GitHubReviewerTracker("reviewer-token", ["acme/app"], http_cls=FakeHTTP), "x",
                           require_proof=True, releases=env.gate)
    proof = VerifiedDecision("bharath", "passkey", "approve", pid, other.digest(pid), True)
    assert other.approve(pid, proof=proof)["state"] == "approved"


def test_a_reviewer_named_like_the_requester_is_refused(env):
    pid = propose(env, environment="staging")
    with pytest.raises(PermissionError, match="requester's name"):
        reviewer(env, name="bot").approve(pid)


def test_github_unreachable_during_approval_leaves_it_pending(env):
    pid = propose(env)
    env.gh.down = True
    with pytest.raises(RuntimeError):
        passkey_approve(env, pid)
    assert state(env, pid) == "pending"


def test_reject_and_reconcile(env):
    pid = propose(env)
    assert passkey_approve(env, pid, "reject")["state"] == "rejected"
    with pytest.raises(PermissionError, match="rejected"):
        do_claim(env, pid)
    pid = propose(env, environment="staging")
    env.conn.execute("UPDATE proposals SET state = 'applying' WHERE id = ?", (pid,))
    env.conn.commit()
    assert reviewer(env).reconcile(pid) == {"proposal_id": pid, "state": "pending"}


def test_releases_need_reviewer_side_github_access(env, monkeypatch):
    pid = propose(env, environment="staging")
    r = ReviewerClient(env.conn, SqliteReviewerTracker(env.conn), "bharath")
    with pytest.raises(PermissionError, match="releases need GitHub access"):
        r.approve(pid)
    assert state(env, pid) == "pending"


# --------------------------------------------------------------------------- the agent's side
def test_agent_tool_files_and_never_deploys(env, tmp_path):
    server = build_server(str(env.db), "bot", RunLog(tmp_path / "r.jsonl"), tracker=SqliteAgentTracker(env.conn),
                          releases=env.reader)
    out = asyncio.run(server.call_tool("propose_release", {
        "repo": "acme/app", "environment": "production", "sha": SHA1, "ref": "refs/heads/main",
        "artifacts": [IMAGE], "required_checks": ["build", "test"], "rationale": "<img src=x onerror=alert(1)>",
        "evidence": ["acme/app#9"], "ticket": "acme/app#3", "pull_request": 9}))
    text = json.dumps(out, default=str)
    assert "pending" in text and "Nothing was deployed" in text
    assert not [x for x in env.gh.log if x[0] != "GET"]
    names = {t.name for t in asyncio.run(server.list_tools())}
    assert not any(re.search(r"approve|deploy|claim|release_wait|callback", n) for n in names)


def test_agent_side_http_can_only_read(env):
    http = FakeHTTP("agent-token", RELEASE_READ_ALLOW, base=API)
    for method, path in [("POST", "/repos/acme/app/actions/runs/5/deployment_protection_rule"),
                         ("POST", "/repos/acme/app/deployments"), ("POST", "/app/installations/77/access_tokens"),
                         ("GET", "/repos/acme/app/installation"), ("PATCH", "/repos/acme/app/check-runs/1"),
                         ("POST", "/repos/acme/app/statuses/" + SHA1)]:
        with pytest.raises(PermissionError, match="blocks"):
            http.request(method, path, {})
    assert {m for m, _ in RELEASE_READ_ALLOW} == {"GET"}
    assert [m for m, _ in GATE_ALLOW if m != "GET"] == ["POST"]


def test_agent_side_never_loads_release_gate_or_review_code():
    src = Path(__file__).resolve().parents[1] / "src"
    code = ("import sys; sys.path.insert(0, 'src'); import commitguard.server, commitguard.releases; "
            "print(sorted(m for m in sys.modules if m in ('commitguard.review', 'commitguard.release_gate')))")
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, cwd=str(src.parent))
    assert out.stdout.strip() == "[]", out.stderr


def test_agent_without_release_setup_gets_a_clear_refusal(env):
    a = AgentClient(env.conn, SqliteAgentTracker(env.conn), "bot")
    with pytest.raises(PermissionError, match="releases aren't set up"):
        a.propose_release("acme/app", "production", SHA1, None, [D1], "x", [], ["build"])


def test_agent_release_filing_is_capped(env, monkeypatch):
    monkeypatch.setattr(releases, "MAX_PENDING_RELEASES_PER_REQUESTER", 2)
    propose(env)
    propose(env)
    with pytest.raises(ValueError, match="pending release proposals"):
        propose(env)


# --------------------------------------------------------------------------- review-server: webhook and pipeline
def payload(run_id=555, environment="production", sha=SHA1, repo="acme/app", ref="refs/heads/main", api=API):
    return {"action": "requested", "environment": environment, "event": "push", "sha": sha, "ref": ref,
            "deployment_callback_url": f"{api}/repos/{repo}/actions/runs/{run_id}/deployment_protection_rule",
            "deployment": {"id": 1, "sha": sha}, "repository": {"full_name": repo}, "installation": {"id": 99999},
            "sender": {"login": "octocat"}}


class Broker:
    def __init__(self, e, monkeypatch):
        monkeypatch.setenv("COMMITGUARD_RELEASE_REQUIRED_CHECKS", "github-actions/build")
        key, pub = keypair(e.tmp, "human")
        self.key = key
        signers = e.tmp / "allowed_signers"
        signers.write_text(f"bharath {pub}\n")
        self.app = review_app(str(e.db), SqliteReviewerTracker, str(signers), allowed_hosts=["broker"],
                              releases=e.gate, webhook_secret=SECRET,
                              pipeline_keys={hashlib.sha256(PIPELINE_KEY.encode()).hexdigest(): "deploy"})

    def call(self, method, path, body=None, headers=None, raw=None):
        async def go():
            async with httpx2.AsyncClient(transport=httpx2.ASGITransport(app=self.app), base_url=ORIGIN) as c:
                content = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
                return await c.request(method, path, content=content, headers=headers or {})
        return asyncio.run(go())

    def hook(self, body, delivery="d-1", sig=None, event="deployment_protection_rule"):
        raw = json.dumps(body).encode()
        sig = sig if sig is not None else "sha256=" + hmac.new(SECRET, raw, hashlib.sha256).hexdigest()
        h = {"X-GitHub-Event": event, "X-GitHub-Delivery": delivery, "Content-Type": "application/json"}
        if sig:
            h["X-Hub-Signature-256"] = sig
        return self.call("POST", "/github/webhook", raw=raw, headers=h)

    def pipe(self, method, path, body=None, key=PIPELINE_KEY):
        return self.call(method, path, body, headers={"Authorization": f"Bearer {key}"} if key else {})


needs_ssh = pytest.mark.skipif(not shutil.which("ssh-keygen"), reason="needs OpenSSH ssh-keygen")


@needs_ssh
def test_webhook_needs_a_valid_hmac(env, monkeypatch):
    b = Broker(env, monkeypatch)
    assert b.hook(payload(), sig="").status_code == 401
    assert b.hook(payload(), sig="sha256=" + "0" * 64).status_code == 401
    assert b.hook(payload(), sig="sha1=" + "0" * 40).status_code == 401
    wrong_key = "sha256=" + hmac.new(b"another-secret-entirely-xx", json.dumps(payload()).encode(),
                                     hashlib.sha256).hexdigest()
    assert b.hook(payload(), sig=wrong_key).status_code == 401
    assert env.conn.execute("SELECT COUNT(*) FROM proposals").fetchone()[0] == 0
    assert not env.gh.log, "an unsigned webhook never reaches GitHub"
    assert b.hook({"zen": "hi"}, event="ping").json() == {"pong": True}
    assert b.hook({"action": "created"}, delivery="d-2", event="push").status_code == 202


@needs_ssh
def test_webhook_files_a_proposal_and_approval_answers_github(env, monkeypatch):
    b = Broker(env, monkeypatch)
    res = b.hook(payload())
    assert res.status_code == 200, res.text
    pid = res.json().get("proposal_id"), res.json()
    pid = pid[0] or pytest.fail(str(pid[1]))
    rel = json.loads(env.conn.execute("SELECT changes FROM proposals WHERE id = ?", (pid,)).fetchone()[0])["release"]
    assert rel["requested_by"] == {"kind": "github-deployment", "id": "github:octocat"} and rel["artifacts"] == []
    report = env.gh.reviews[-1]
    assert report[:2] == ("acme/app", 555) and "state" not in report[2] and pid in report[2]["comment"]
    passkey_approve(env, pid)
    repo, run_id, body, token = env.gh.reviews[-1]
    assert (repo, run_id, body["state"], body["environment_name"]) == ("acme/app", 555, "approved", "production")
    assert env.gh.tokens[token] == "acme/app"
    assert env.conn.execute("SELECT state FROM release_gates WHERE run_id = 555").fetchone()[0] == "approved"


@needs_ssh
def test_replayed_webhooks_change_nothing(env, monkeypatch):
    b = Broker(env, monkeypatch)
    first = b.hook(payload()).json()
    assert b.hook(payload()).json() == {"duplicate": True}
    assert b.hook(payload(), delivery="d-new").json() == {"duplicate": True}  # same body, new delivery id
    assert env.conn.execute("SELECT COUNT(*) FROM proposals").fetchone()[0] == 1
    assert first["state"] == "waiting"


@needs_ssh
def test_webhook_rejection_and_refusals_answer_the_run(env, monkeypatch):
    b = Broker(env, monkeypatch)
    pid = b.hook(payload()).json()["proposal_id"]
    passkey_approve(env, pid, "reject")
    assert env.gh.reviews[-1][2]["state"] == "rejected"
    pid = b.hook(payload(run_id=556), delivery="d-2").json()["proposal_id"]
    env.gh.refs[("acme/app", "heads/main")] = ("commit", SHA2)
    with pytest.raises(ValueError):
        passkey_approve(env, pid)
    assert env.gh.reviews[-1][1] == 556 and env.gh.reviews[-1][2]["state"] == "rejected"


@needs_ssh
def test_webhook_for_a_red_commit_rejects_the_run(env, monkeypatch):
    b = Broker(env, monkeypatch)
    env.gh.runs[SHA1].append(run(7, "test", conclusion="failure"))
    out = b.hook(payload()).json()
    assert "failing" in out["rejected"] and env.gh.reviews[-1][2]["state"] == "rejected"


@needs_ssh
@pytest.mark.parametrize("bad", [
    payload(repo="acme/other"),
    {**payload(), "deployment_callback_url": f"{API}/repos/acme/other/actions/runs/1/deployment_protection_rule"},
    {**payload(), "deployment_callback_url": "https://evil.example/repos/acme/app/actions/runs/1/deployment_protection_rule"},
    {**payload(), "deployment_callback_url": f"{API}/repos/acme/app/actions/runs/1/deployment_protection_rule?x=1"},
    {**payload(), "environment": "prоduction"},
    {**payload(), "sha": SHA1.upper()},
])
def test_webhook_with_bad_fields_files_nothing(env, bad, monkeypatch):
    b = Broker(env, monkeypatch)
    assert b.hook(bad).status_code == 422
    assert env.conn.execute("SELECT COUNT(*) FROM proposals").fetchone()[0] == 0
    assert not env.gh.reviews


@needs_ssh
def test_webhook_links_to_the_pipelines_digest_bound_proposal(env, monkeypatch):
    b = Broker(env, monkeypatch)
    filed = b.pipe("POST", "/releases", {"repo": "acme/app", "environment": "production", "sha": SHA1,
                                         "ref": "refs/heads/main", "artifacts": [IMAGE], "required_checks": ["test"]})
    pid = filed.json()["proposal_id"]
    assert b.hook(payload()).json()["proposal_id"] == pid  # same commit and environment: one proposal
    assert b.hook(payload(environment="staging"), delivery="d-2").json()["proposal_id"] != pid
    passkey_approve(env, pid)
    assert env.gh.reviews[-1][2]["state"] == "approved"


@needs_ssh
def test_policy_auto_approves_a_staging_webhook(env, monkeypatch):
    monkeypatch.setenv("COMMITGUARD_RELEASE_AUTO_APPROVE", "staging")
    b = Broker(env, monkeypatch)
    out = b.hook(payload(environment="staging")).json()
    assert out["policy"]["state"] == "approved" and env.gh.reviews[-1][2]["state"] == "approved"
    out = b.hook(payload(run_id=9), delivery="d-2").json()
    assert "policy" not in out and env.gh.reviews[-1][2].get("state") is None  # production: waits for a person


@needs_ssh
def test_callback_failure_is_reported_and_the_run_keeps_waiting(env, monkeypatch):
    b = Broker(env, monkeypatch)
    pid = b.hook(payload()).json()["proposal_id"]
    env.gh.callback_fails = True
    out = passkey_approve(env, pid)
    assert out["state"] == "approved" and out["github"][0]["state"] == "waiting" and "502" in out["github"][0]["error"]
    assert audits(env.conn, "github_deployment_review_failed")


@needs_ssh
def test_pipeline_endpoints_need_a_pipeline_key_and_cant_decide(env, monkeypatch):
    b = Broker(env, monkeypatch)
    body = {"repo": "acme/app", "environment": "production", "sha": SHA1, "artifacts": [IMAGE],
            "required_checks": ["test"]}
    assert b.pipe("POST", "/releases", body, key=None).status_code == 401
    assert b.pipe("POST", "/releases", body, key="cgk_agent_key").status_code == 401
    pid = b.pipe("POST", "/releases", body).json()["proposal_id"]
    assert b.pipe("POST", "/releases", body).json() == {"proposal_id": pid, "state": "pending", "reused": True}
    assert b.pipe("GET", f"/releases/{pid}").json()["state"] == "pending"
    assert b.pipe("POST", f"/releases/{pid}/claim", body).status_code == 403  # not approved
    assert b.pipe("POST", "/decisions", {"proposal_id": pid, "decision": "approve", "signature": ""}).status_code == 403
    assert b.pipe("GET", "/releases/p_0000000000").status_code == 404
    assert b.pipe("POST", "/releases", {**body, "artifacts": []}).status_code == 409
    listing = b.call("GET", "/proposals").json()
    assert listing["proposals"][0]["kind"] == "release" and "release" not in listing["proposals"][0]


@needs_ssh
def test_signed_production_decision_over_http_then_claim(env, monkeypatch):
    b = Broker(env, monkeypatch)
    body = {"repo": "acme/app", "environment": "production", "sha": SHA1, "artifacts": [IMAGE],
            "required_checks": ["test"], "ticket": "ENG-7"}
    pid = b.pipe("POST", "/releases", body).json()["proposal_id"]
    digest = b.call("GET", "/proposals").json()["proposals"][0]["digest"]
    sig = sign_decision("approve", pid, digest, b.key)
    res = b.call("POST", "/decisions", {"proposal_id": pid, "decision": "approve", "signature": sig})
    assert res.status_code == 200 and res.json()["state"] == "approved", res.text
    assert b.pipe("GET", f"/releases/{pid}").json()["state"] == "approved"
    bad = b.pipe("POST", f"/releases/{pid}/claim", {**body, "environment": "staging"})
    assert bad.status_code == 409 and state(env, pid) == "refused"


@needs_ssh
def test_release_wait_cli_end_to_end(env, monkeypatch, capsys):
    b = Broker(env, monkeypatch)
    out_file = env.tmp / "github_output"
    monkeypatch.setenv("GITHUB_OUTPUT", str(out_file))
    monkeypatch.setenv("COMMITGUARD_PIPELINE_KEY", PIPELINE_KEY)

    def remote(url, path, payload=None, headers=None):
        res = b.call("POST" if payload is not None else "GET", path, payload, headers)
        if res.status_code >= 400:
            raise PermissionError(res.json().get("error"))
        return res.json()

    def sleep(_):
        pid = env.conn.execute("SELECT id FROM proposals").fetchone()[0]
        if state(env, pid) == "pending":
            passkey_approve(env, pid)

    monkeypatch.setattr(cli, "_remote", remote)
    monkeypatch.setattr(cli.time, "sleep", sleep)
    argv = ["commitguard", "--db", str(env.db), "release", "wait", "--remote", "https://broker", "--repo", "acme/app",
            "--environment", "production", "--sha", SHA1, "--ref", "refs/heads/main", "--artifact", IMAGE,
            "--check", "test", "--ticket", "ENG-12", "--interval", "1", "--timeout", "30"]
    monkeypatch.setattr(sys, "argv", argv)
    cli.main()
    outputs = dict(line.split("=", 1) for line in out_file.read_text().splitlines())
    assert outputs["sha"] == SHA1 and outputs["digest"] == D1 and outputs["proposal_id"].startswith("p_")
    assert json.loads(capsys.readouterr().out)["state"] == "released"
    # Run again: the approval was used; the new proposal is pending, and a rejection fails the step.

    def reject(_):
        pid = env.conn.execute("SELECT id FROM proposals WHERE state = 'pending'").fetchone()[0]
        passkey_approve(env, pid, "reject")
    monkeypatch.setattr(cli.time, "sleep", reject)
    with pytest.raises(SystemExit):
        cli.main()
    assert "rejected; nothing may be deployed" in capsys.readouterr().err
    monkeypatch.setattr(sys, "argv", ["commitguard", "--db", str(env.db), "release", "trail", "ENG-12"])
    cli.main()
    assert "released" in capsys.readouterr().out


def test_release_wait_fails_closed_on_a_mismatched_answer(env, monkeypatch, capsys):
    monkeypatch.setenv("COMMITGUARD_PIPELINE_KEY", PIPELINE_KEY)
    answers = iter([{"proposal_id": "p_0123456789", "state": "pending"}, {"state": "approved"},
                    {"state": "released", "sha": SHA2, "environment": "production", "repo": "acme/app",
                     "artifacts": [{"name": "", "digest": D1}]}])
    monkeypatch.setattr(cli, "_remote", lambda *a, **k: next(answers))
    monkeypatch.setattr(sys, "argv", ["commitguard", "release", "wait", "--remote", "https://b", "--repo", "acme/app",
                                      "--environment", "production", "--sha", SHA1, "--artifact", D1])
    with pytest.raises(SystemExit):
        cli.main()
    assert "doesn't match" in capsys.readouterr().err
    monkeypatch.delenv("COMMITGUARD_PIPELINE_KEY")
    with pytest.raises(SystemExit):
        cli.main()
    assert "COMMITGUARD_PIPELINE_KEY" in capsys.readouterr().err


def test_release_wait_times_out_and_file_only(env, monkeypatch, capsys):
    monkeypatch.setenv("COMMITGUARD_PIPELINE_KEY", PIPELINE_KEY)
    monkeypatch.setattr(cli, "_remote", lambda url, path, payload=None, headers=None:
                        {"proposal_id": "p_0123456789", "state": "pending"})
    monkeypatch.setattr(cli.time, "sleep", lambda _: None)
    base = ["commitguard", "release", "wait", "--remote", "https://b", "--repo", "acme/app",
            "--environment", "production", "--sha", SHA1, "--artifact", D1]
    monkeypatch.setattr(sys, "argv", base + ["--timeout", "1"])
    t = iter([0, 0, 5, 5, 5])
    monkeypatch.setattr(cli.time, "time", lambda: next(t))
    with pytest.raises(SystemExit):
        cli.main()
    assert "no decision" in capsys.readouterr().err
    monkeypatch.setattr(sys, "argv", base + ["--file-only"])
    cli.main()
    assert json.loads(capsys.readouterr().out)["proposal_id"] == "p_0123456789"


def test_review_listing_shows_release_facts_first(env, monkeypatch, capsys):
    propose(env)
    monkeypatch.setattr(sys, "argv", ["commitguard", "--db", str(env.db), "review"])
    cli.main()
    rows = json.loads(capsys.readouterr().out)
    assert list(rows[0])[0] == "release"
    s = rows[0]["release"]
    assert s["environment"] == "production" and s["production"] and s["sha_short"] == SHA1[:12]
    assert s["artifacts_short"] == ["ghcr.io/acme/app@sha256:111111111111"] and s["checks"] == \
        "2/2 required checks success" and s["requested_by"] == "agent:bot" and s["ticket"] == "ENG-12"


# --------------------------------------------------------------------------- configuration and helpers
def test_webhook_signature_helper():
    body = b'{"a":1}'
    good = "sha256=" + hmac.new(SECRET, body, hashlib.sha256).hexdigest()
    assert verify_webhook(SECRET, body, good)
    assert not verify_webhook(SECRET, body + b" ", good)
    assert not verify_webhook(b"", body, good)
    assert not verify_webhook(SECRET, body, None)
    assert not verify_webhook(SECRET, body, good.upper())


def test_gate_from_env(env, monkeypatch, tmp_path):
    assert gate_from_env(FakeHTTP) is None
    monkeypatch.setenv("COMMITGUARD_GITHUB_REPOS", "acme/app")
    monkeypatch.setenv("COMMITGUARD_REVIEWER_GITHUB_TOKEN", "reviewer-token")
    g = gate_from_env(FakeHTTP)
    assert not g.can_review_deployments and g.ref_sha("acme", "app", "refs/heads/main") == SHA1
    with pytest.raises(PermissionError, match="needs a GitHub App"):
        g.review_deployment("acme", "app", 1, "production", "approved", "x")
    monkeypatch.setenv("COMMITGUARD_GITHUB_APP_ID", APP_ID)
    with pytest.raises(ValueError, match="both"):
        gate_from_env(FakeHTTP)
    key = tmp_path / "app.pem"
    key.write_text(env.pem)
    monkeypatch.setenv("COMMITGUARD_GITHUB_APP_KEY_FILE", str(key))
    g = gate_from_env(FakeHTTP)
    assert g.can_review_deployments and g.checks("acme", "app", SHA1)
    env.gh.installed.pop("acme/app")
    g2 = gate_from_env(FakeHTTP)
    with pytest.raises(PermissionError, match="isn't installed"):
        g2.ref_sha("acme", "app", "refs/heads/main")
    with pytest.raises(ValueError):
        GitHubAppAuth("not an id", env.pem, API)
    with pytest.raises(ValueError):
        GitHubAppAuth(APP_ID, "not a key", API)


def test_review_server_refuses_release_settings_without_github(env, monkeypatch, tmp_path):
    signers = tmp_path / "allowed_signers"
    signers.write_text("")
    with pytest.raises(SystemExit, match="release endpoints need GitHub access"):
        review_app(str(env.db), SqliteReviewerTracker, str(signers), releases=None, webhook_secret=SECRET,
                   pipeline_keys={})
    token_gate = ReleaseGate(SITE, {"acme/app"}, token="reviewer-token", http_cls=FakeHTTP)
    with pytest.raises(SystemExit, match="needs a GitHub App"):
        review_app(str(env.db), SqliteReviewerTracker, str(signers), releases=token_gate, webhook_secret=SECRET,
                   pipeline_keys={})
    monkeypatch.setenv("COMMITGUARD_GITHUB_WEBHOOK_SECRET", "short")
    with pytest.raises(SystemExit, match="at least 20"):
        review_app(str(env.db), SqliteReviewerTracker, str(signers), releases=env.gate, pipeline_keys={})
    secret_file = tmp_path / "secret"
    secret_file.write_bytes(SECRET + b"\n")
    monkeypatch.setenv("COMMITGUARD_GITHUB_WEBHOOK_SECRET_FILE", str(secret_file))
    assert review_app(str(env.db), SqliteReviewerTracker, str(signers), releases=env.gate, pipeline_keys={})


def test_release_reader_from_env(monkeypatch):
    from commitguard.server import release_reader_from_env
    monkeypatch.delenv("COMMITGUARD_GITHUB_TOKEN", raising=False)
    assert release_reader_from_env() is None
    monkeypatch.setenv("COMMITGUARD_GITHUB_TOKEN", "t")
    monkeypatch.setenv("COMMITGUARD_GITHUB_REPOS", "acme/app")
    r = release_reader_from_env()
    assert r.repos == {"acme/app"} and r.site.host == "github.com"


def test_ticket_and_pull_request_values(env):
    assert releases.ticket("eng-12") == "ENG-12" and releases.ticket("Acme/App#07") == "acme/app#7"
    assert releases.ticket(None) is None
    with pytest.raises(ValueError):
        releases.ticket("not a ticket")
    for bad in (0, -1, True, "9"):
        with pytest.raises(ValueError):
            releases.pull_request(bad)
    with pytest.raises(ValueError):
        releases.check_specs(["bad\nname"])
    assert releases.check_specs(["github-actions/test", "test", "test"]) == [
        {"app": "", "name": "test"}, {"app": "github-actions", "name": "test"}]


def test_principal_of_the_reader(env):
    assert env.reader.principal() == "github:agent-bot"
    env.gh.down = True
    assert env.reader.principal() is None


def test_installation_tokens_are_cached_per_repository(env):
    env.gate.checks("acme", "app", SHA1)
    env.gate.checks("acme", "app", SHA1)
    assert len(env.gh.tokens) == 1
    assert time.time() > 0


@needs_ssh
def test_an_agents_proposal_is_never_attached_to_a_github_run(env, monkeypatch):
    b = Broker(env, monkeypatch)
    agents = propose(env, arts=[f"ghcr.io/acme/app@{D2}"])  # the agent names a digest of its choosing
    out = b.hook(payload()).json()
    assert out["proposal_id"] != agents
    assert env.conn.execute("SELECT proposal_id FROM release_gates").fetchone()[0] == out["proposal_id"]
    passkey_approve(env, agents)
    assert all(r[2].get("state") != "approved" for r in env.gh.reviews)  # the run still waits for its own


@needs_ssh
def test_a_webhook_that_failed_on_github_can_be_redelivered(env, monkeypatch):
    b = Broker(env, monkeypatch)
    env.gh.down = True
    assert b.hook(payload()).status_code == 502
    env.gh.down = False
    res = b.hook(payload())  # GitHub's redelivery: same id, same body
    assert res.status_code == 200 and res.json()["state"] == "waiting"


def test_cli_refuses_a_production_release_in_a_batch_before_signing(env, monkeypatch, capsys):
    prod = propose(env)
    monkeypatch.setattr(sys, "argv", ["commitguard", "--db", str(env.db), "approve", "--reviewer", "bharath",
                                      "--batch", prod, "--sign-with", "/nonexistent/key"])
    with pytest.raises(SystemExit):
        cli.main()
    assert "never approved in a batch" in capsys.readouterr().err


@needs_ssh
def test_github_is_answered_with_its_own_spelling_of_the_environment(env, monkeypatch):
    b = Broker(env, monkeypatch)
    pid = b.hook(payload(environment="Production")).json()["proposal_id"]
    rel = json.loads(env.conn.execute("SELECT changes FROM proposals WHERE id = ?", (pid,)).fetchone()[0])["release"]
    assert rel["environment"] == "production"
    passkey_approve(env, pid)
    assert env.gh.reviews[-1][2]["environment_name"] == "Production"


def test_one_proposal_answers_one_run(env):
    import sqlite3
    pid = propose(env)
    env.conn.execute("INSERT INTO release_gates (run_id, environment, proposal_id, repo, sha, state, created_at) "
                     "VALUES (1, 'production', ?, 'acme/app', ?, 'waiting', 'x')", (pid, SHA1))
    with pytest.raises(sqlite3.IntegrityError):
        env.conn.execute("INSERT INTO release_gates (run_id, environment, proposal_id, repo, sha, state, created_at) "
                         "VALUES (2, 'production', ?, 'acme/app', ?, 'waiting', 'x')", (pid, SHA1))
