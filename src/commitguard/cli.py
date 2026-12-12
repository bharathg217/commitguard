"""Human review CLI.

  commitguard seed
  commitguard review    [--remote URL] [--sign-with KEY]
  commitguard approve   <proposal_id> [--sign-with KEY] [--remote URL] [--allow-leak]
  commitguard approve   --batch <id> <id> ... [--sign-with KEY] [--remote URL]
  commitguard reject    <proposal_id> [--sign-with KEY] [--remote URL] --reason "..."
  commitguard reconcile <proposal_id>
  commitguard new-agent-key <agent-name>
  commitguard review-server            (the reviewer process of a broker deployment)
  commitguard passkey-enroll --name NAME (one-time code to enroll a passkey at /enroll)
  commitguard release wait  --remote URL --repo O/R --environment ENV --sha SHA --artifact DIGEST ...
                            (a pipeline step: file a release, wait for a person, claim it; see docs/RELEASES.md)
  commitguard release trail <proposal_id | ticket>   (audit chain: ticket -> commit -> release -> decision)

Local mode works on the database directly with this machine's reviewer token. With
--remote, decisions go to a review-server that holds the token; this machine needs only
the signing key (with COMMITGUARD_APPROVAL_SIGNERS set there, nothing else can approve).
With the GitHub backend the reviewer is the owner of COMMITGUARD_REVIEWER_GITHUB_TOKEN
(on the host named by COMMITGUARD_GITHUB_API_URL, the same setting the agent side uses);
--reviewer is ignored in favour of that verified identity.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from .demo import DEMO_ISSUES, seed
from .review import (
    GitHubReviewerTracker,
    JiraReviewerTracker,
    ReviewerClient,
    RoutedReviewerTracker,
    SqliteReviewerTracker,
    batch_items,
    sign_batch,
    sign_bytes,
    sign_decision,
)
from .store import connect


def reviewer_tracker(conn):
    from .server import backends_from_env
    names = backends_from_env()
    if names == {"sqlite"}:
        return SqliteReviewerTracker(conn)
    github = jira = None
    if "github" in names:
        github = GitHubReviewerTracker(os.environ.get("COMMITGUARD_REVIEWER_GITHUB_TOKEN", ""),
                                       os.environ.get("COMMITGUARD_GITHUB_REPOS", "").split(","),
                                       api_url=os.environ.get("COMMITGUARD_GITHUB_API_URL"))
    if "jira" in names:
        jira = JiraReviewerTracker(os.environ.get("COMMITGUARD_JIRA_URL", ""),
                                   os.environ.get("COMMITGUARD_REVIEWER_JIRA_EMAIL", ""),
                                   os.environ.get("COMMITGUARD_REVIEWER_JIRA_TOKEN", ""),
                                   os.environ.get("COMMITGUARD_JIRA_PROJECTS", "").split(","),
                                   flavor=os.environ.get("COMMITGUARD_JIRA_FLAVOR", "cloud"))
    return RoutedReviewerTracker(github=github, jira=jira)


def _remote(url: str, path: str, payload: dict | None = None, headers: dict | None = None) -> Any:
    parsed = urllib.parse.urlsplit(url)
    loopback = parsed.hostname in ("127.0.0.1", "localhost", "::1")
    if parsed.scheme != "https" and not (parsed.scheme == "http" and loopback):
        raise ValueError("--remote must be https (plain http only to this machine)")
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(url.rstrip("/") + path, data=data, method="POST" if data else "GET",  # noqa: S310
                                 headers={"Content-Type": "application/json", **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:  # noqa: S310 - scheme checked above
            return json.loads(resp.read())
    except urllib.error.HTTPError as e:
        detail = json.loads(e.read() or b"{}").get("error", f"HTTP {e.code}")
        raise PermissionError(detail) from None


def main() -> None:
    p = argparse.ArgumentParser(prog="commitguard")
    p.add_argument("--db", default=os.environ.get("COMMITGUARD_DB", "commitguard.db"))
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("seed")
    k = sub.add_parser("new-agent-key", help="make a key for one agent of a shared HTTP server")
    k.add_argument("agent_name")
    rv = sub.add_parser("review")
    rv.add_argument("--remote", metavar="URL", help="a review-server to read from")
    rv.add_argument("--sign-with", metavar="KEY", help="sign the request to see full text (held comments, titles)")
    rs = sub.add_parser("review-server", help="run the reviewer process that applies signed decisions")
    rs.add_argument("--port", type=int, default=int(os.environ.get("REVIEW_PORT", "8090")))
    pe = sub.add_parser("passkey-enroll", help="show a one-time code (in this terminal only) to enroll a passkey")
    pe.add_argument("--name", required=True, help="the reviewer this passkey belongs to")
    pe.add_argument("--passkeys", default=os.environ.get("COMMITGUARD_PASSKEYS", ""),
                    help="the allowed-passkeys file (default: $COMMITGUARD_PASSKEYS)")
    for name in ("approve", "reject", "reconcile"):
        s = sub.add_parser(name)
        s.add_argument("proposal_id", nargs="?" if name == "approve" else None)
        s.add_argument("--reviewer", default=os.environ.get("USER") or os.environ.get("USERNAME", ""))
        if name == "reject":
            s.add_argument("--reason", default="")
        if name in ("approve", "reject"):
            s.add_argument("--sign-with", metavar="KEY",
                           help="SSH key (or its .pub, for a key held by an agent such as Secretive) to sign "
                                "the decision; required when COMMITGUARD_APPROVAL_SIGNERS is set")
            s.add_argument("--remote", metavar="URL", help="send the signed decision to a review-server")
        if name == "approve":
            s.add_argument("--allow-leak", action="store_true",
                           help="approve a title written after the agent read somewhere more private")
            s.add_argument("--batch", nargs="+", metavar="ID",
                           help="approve these proposals with one signature (up to 50; leak-flagged ones "
                                "are refused and need their own approval)")
    rel = sub.add_parser("release", help="release gate: wait for approval in a pipeline, or show a trail")
    rsub = rel.add_subparsers(dest="release_cmd", required=True)
    rw = rsub.add_parser("wait", help="file a release with a review-server, wait for a person, then claim it")
    rw.add_argument("--remote", required=True, metavar="URL", help="the review-server")
    rw.add_argument("--repo", required=True)
    rw.add_argument("--environment", required=True)
    rw.add_argument("--sha", required=True)
    rw.add_argument("--ref", help="refs/heads/BRANCH or refs/tags/TAG that must still point at --sha")
    rw.add_argument("--artifact", action="append", required=True, metavar="DIGEST",
                    help="sha256:<hex> or NAME@sha256:<hex>; repeat for several")
    rw.add_argument("--check", action="append", default=[], metavar="NAME",
                    help="a required check (NAME or APP/NAME); repeat for several")
    rw.add_argument("--ticket")
    rw.add_argument("--pull-request", type=int)
    rw.add_argument("--rationale", default="")
    rw.add_argument("--run-id", default=os.environ.get("GITHUB_RUN_ID", ""))
    rw.add_argument("--timeout", type=int, default=3600, help="seconds to wait for a decision (default 3600)")
    rw.add_argument("--interval", type=int, default=10, help="seconds between polls (default 10)")
    rw.add_argument("--file-only", action="store_true",
                    help="file (or find) the proposal and print its id without waiting or claiming")
    rt = rsub.add_parser("trail", help="the audit chain for a ticket or a release proposal")
    rt.add_argument("key", help="a release proposal id, or a ticket (ENG-12, owner/repo#7)")
    args = p.parse_args()
    if args.cmd == "release":
        try:
            result = release_command(args)
        except (ValueError, PermissionError, LookupError, TimeoutError) as exc:
            print(f"refused: {exc}", file=sys.stderr)
            raise SystemExit(1) from None
        print(json.dumps(result, indent=2))
        return
    if args.cmd == "approve":
        if bool(args.proposal_id) == bool(args.batch):
            p.error("approve takes one proposal id, or --batch with one or more ids")
        if args.batch and args.allow_leak:
            p.error("--allow-leak can't be used with --batch: approve each leak-flagged proposal on its own")

    if args.cmd == "new-agent-key":
        import hashlib
        import re
        import secrets
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", args.agent_name):
            raise SystemExit("agent names use letters, digits, '.', '_' and '-'")
        key = "cgk_" + secrets.token_urlsafe(32)
        print(f"Agent key for {args.agent_name} (shown once; put it in that agent's MCP client config as\n"
              f"the header  Authorization: Bearer <key>):\n\n  {key}\n\n"
              "Add this to the server's COMMITGUARD_AGENT_KEYS (comma-separated; only the hash is stored):\n\n"
              f"  {args.agent_name}={hashlib.sha256(key.encode()).hexdigest()}")
        return
    if args.cmd == "passkey-enroll":
        passkey_enroll(args.name, args.passkeys, os.environ.get("REVIEW_ORIGIN", ""))
        return
    if args.cmd == "review-server":
        import uvicorn

        from .review_server import review_app
        passkeys = None
        if os.environ.get("COMMITGUARD_PASSKEYS"):
            from .passkeys import PasskeyAuthority
            passkeys = PasskeyAuthority.from_env()
        app = review_app(args.db, reviewer_tracker, os.environ.get("COMMITGUARD_APPROVAL_SIGNERS", ""),
                         passkeys=passkeys)
        uvicorn.run(app, host=os.environ.get("REVIEW_HOST", "127.0.0.1"), port=args.port, access_log=False,
                    proxy_headers=False)
        return

    try:
        if getattr(args, "remote", None):
            result = remote_command(args)
        else:
            result = local_command(args)
    except (ValueError, PermissionError, LookupError) as exc:
        # A refusal is the guarantee working, not a crash: say why, in one line, and exit non-zero.
        print(f"refused: {exc}", file=sys.stderr)
        raise SystemExit(1) from None
    if result is None:
        return
    print(json.dumps(result, indent=2) if result != [] else "No pending proposals.")
    if isinstance(result, dict) and result.get("batch") and result.get("refused"):
        print(f"refused: {result['refused']} of {result['approved'] + result['refused']} proposals were not "
              "approved (see each one's error above)", file=sys.stderr)
        raise SystemExit(1)


def open_terminal(mode: str):
    """The controlling terminal itself, not stdout: output written here doesn't reach a pipe
    or a log that captured this command's output. Raises OSError without a terminal."""
    return open("CONOUT$" if mode == "w" else "CONIN$", mode, encoding="utf-8") if os.name == "nt" \
        else open("/dev/tty", mode, encoding="utf-8")  # noqa: SIM115


def passkey_enroll(name: str, passkeys_file: str, origin: str) -> None:
    from .passkeys import NAME, create_enrollment
    if not passkeys_file:
        raise SystemExit("set COMMITGUARD_PASSKEYS (or --passkeys) to the review-server's allowed-passkeys file")
    if not NAME.fullmatch(name):
        raise SystemExit("reviewer names use letters, digits, '.', '_', '@' and '-' (up to 64)")
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        raise SystemExit("run passkey-enroll yourself, in an interactive terminal: the code is shown only there")
    try:
        out, keyboard = open_terminal("w"), open_terminal("r")
    except OSError:
        raise SystemExit("run passkey-enroll yourself, in an interactive terminal: the code is shown only there") \
            from None
    with out, keyboard:
        out.write(f"Enroll a new passkey for reviewer '{name}'. If you didn't run this command yourself, "
                  "press Enter now.\nType the reviewer name again to continue: ")
        out.flush()
        if keyboard.readline().strip() != name:
            raise SystemExit("cancelled: nothing was created")
        code = create_enrollment(passkeys_file, name)
        where = f"{origin.rstrip('/')}/enroll#code={code}" if origin else "the review-server's /enroll page"
        out.write(f"\nOne-time code (10 minutes, works once; don't paste it anywhere else):\n\n    {code}\n\n"
                  f"Open {where}\nand confirm with Face ID, a fingerprint, Windows Hello, your screen lock "
                  "or a security key.\n")
        out.flush()
    print("Enrollment code shown on your terminal (not in this output).")


def decision_name(args) -> str:
    """What the signature says: a leak acknowledgement is part of what is signed."""
    return "approve+leak" if args.cmd == "approve" and getattr(args, "allow_leak", False) else args.cmd


def local_command(args) -> Any:
    conn = connect(args.db)
    if args.cmd == "seed":
        seed(conn)
        print(f"Seeded {len(DEMO_ISSUES)} issues into {args.db}")
        return None
    if args.cmd == "review":
        listing = ReviewerClient(conn, SqliteReviewerTracker(conn), "viewer").pending()
        # A release's machine-derived facts come first; agent-written text is only ever JSON data here.
        return [{"release": r["release"], **r} if "release" in r else r for r in listing]
    reviewer = ReviewerClient(conn, reviewer_tracker(conn), args.reviewer)
    if getattr(args, "batch", None):
        rows = {r["id"]: r for r in reviewer.pending()}
        items = _batch_from(args.batch, rows, "in this database")
        signature = sign_batch(items, os.path.expanduser(args.sign_with)) if args.sign_with else None
        return reviewer.approve_batch(items, signature=signature)
    signature = None
    if getattr(args, "sign_with", None):
        signature = sign_decision(decision_name(args), args.proposal_id, reviewer.digest(args.proposal_id),
                                  os.path.expanduser(args.sign_with))
    if args.cmd == "approve":
        return reviewer.approve(args.proposal_id, allow_leak=args.allow_leak, signature=signature)
    if args.cmd == "reject":
        return reviewer.reject(args.proposal_id, args.reason, signature=signature)
    return reviewer.reconcile(args.proposal_id)


def _batch_from(ids: list[str], pending: dict[str, dict], where: str) -> dict[str, str]:
    """{id: digest} for the batch, refused before anything is signed if an id isn't pending or
    carries a leak flag, so a touch is never spent on a batch that can't go through."""
    if len(set(ids)) != len(ids):
        raise ValueError("a proposal id is listed twice in --batch")
    missing = [i for i in ids if i not in pending or pending[i]["state"] != "pending"]
    if missing:
        raise LookupError(f"not pending {where}: {', '.join(missing)}")
    prod = [i for i in ids if (pending[i].get("release") or {}).get("production") or
            (pending[i].get("kind") == "release" and "release" not in pending[i])]
    if prod:
        raise PermissionError(f"{', '.join(prod)} are production releases (or releases this listing can't show): "
                              "they are never approved in a batch; approve each on its own")
    leaky = [i for i in ids if pending[i].get("leak_sources")]
    if leaky:
        raise PermissionError(f"{', '.join(leaky)} carry a leak flag and can't be approved in a batch; "
                              "approve each on its own (with --allow-leak for a new title)")
    return batch_items({i: pending[i]["digest"] for i in ids})


def remote_command(args) -> Any:
    from .review_server import list_message
    headers = {}
    if args.cmd == "review" and args.sign_with:
        stamp = int(time.time())
        sig = sign_bytes(list_message(stamp), os.path.expanduser(args.sign_with))
        headers = {"X-CommitGuard-Time": str(stamp),
                   "X-CommitGuard-Signature": base64.b64encode(sig.encode()).decode()}
    listing = _remote(args.remote, "/proposals", headers=headers)
    if args.cmd == "review":
        return listing["proposals"]
    if not args.sign_with:
        raise PermissionError("remote decisions must be signed: add --sign-with <key>")
    if getattr(args, "batch", None):
        items = _batch_from(args.batch, {r["id"]: r for r in listing["proposals"]}, f"on {args.remote}")
        signature = sign_batch(items, os.path.expanduser(args.sign_with))
        return _remote(args.remote, "/decisions/batch",
                       {"items": [{"proposal_id": k, "digest": v} for k, v in items.items()],
                        "signature": signature})
    match = [r for r in listing["proposals"] if r["id"] == args.proposal_id]
    if not match:
        raise LookupError(f"proposal {args.proposal_id} is not pending on {args.remote}")
    signature = sign_decision(decision_name(args), args.proposal_id, match[0]["digest"],
                              os.path.expanduser(args.sign_with))
    payload = {"proposal_id": args.proposal_id, "decision": args.cmd, "signature": signature,
               "reason": getattr(args, "reason", ""), "allow_leak": getattr(args, "allow_leak", False)}
    return _remote(args.remote, "/decisions", payload)


if __name__ == "__main__":
    main()


def release_command(args) -> Any:
    if args.release_cmd == "trail":
        from .releases import trail
        return trail(connect(args.db), args.key)
    return release_wait(args)


def _github_output(values: dict[str, str]) -> None:
    path = os.environ.get("GITHUB_OUTPUT")
    if not path:
        return
    with open(path, "a", encoding="utf-8") as f:
        for k, v in values.items():
            if "\n" in v or "\r" in v:
                raise ValueError("refusing to write a multi-line output")
            f.write(f"{k}={v}\n")


def release_wait(args) -> dict:
    """File (or find) the release, wait for a person's decision, then claim the approval and
    check that what comes back is exactly what this step asked for. Fails closed."""
    from .releases import artifacts, commit_sha, environment
    key = os.environ.get("COMMITGUARD_PIPELINE_KEY", "").strip()
    if not key:
        raise PermissionError("set COMMITGUARD_PIPELINE_KEY (a secret) to this pipeline's key")
    headers = {"Authorization": f"Bearer {key}"}
    want = {"repo": args.repo.lower(), "environment": environment(args.environment), "sha": commit_sha(args.sha),
            "artifacts": artifacts(args.artifact)}
    payload = {**want, "artifacts": args.artifact, "ref": args.ref, "required_checks": args.check,
               "ticket": args.ticket, "pull_request": args.pull_request, "run_id": args.run_id,
               "rationale": args.rationale or None, "evidence": []}
    filed = _remote(args.remote, "/releases", payload, headers=headers)
    pid = str(filed.get("proposal_id", ""))
    if not pid.startswith("p_"):
        raise ValueError("the review-server didn't return a proposal id")
    print(f"release proposal {pid}: {want['environment']} {want['sha'][:12]} ({filed.get('state')})", file=sys.stderr)
    if args.file_only:
        _github_output({"proposal_id": pid})
        return {"proposal_id": pid, "state": filed.get("state")}
    deadline = time.time() + max(1, args.timeout)
    while True:
        status = _remote(args.remote, f"/releases/{pid}", headers=headers)
        state = status.get("state")
        if state == "approved":
            break
        if state not in ("pending", "applying"):
            raise PermissionError(f"release {pid} is {state}; nothing may be deployed")
        if time.time() >= deadline:
            raise TimeoutError(f"no decision on {pid} within {args.timeout} seconds; nothing may be deployed")
        time.sleep(max(1, args.interval))
    got = _remote(args.remote, f"/releases/{pid}/claim", {**want, "artifacts": args.artifact}, headers=headers)
    # Fail closed: the claim must name exactly what this step asked for.
    if got.get("state") != "released" or got.get("sha") != want["sha"] or \
            got.get("environment") != want["environment"] or got.get("repo") != want["repo"] or \
            got.get("artifacts") != want["artifacts"]:
        raise PermissionError("the review-server's answer doesn't match this release; nothing may be deployed")
    digests = [a["digest"] for a in want["artifacts"]]
    _github_output({"proposal_id": pid, "sha": want["sha"], "digest": digests[0],
                    "artifacts": json.dumps(want["artifacts"], separators=(",", ":"))})
    return got
