"""Human review CLI.

  commitguard seed
  commitguard review    [--remote URL] [--sign-with KEY]
  commitguard approve   <proposal_id> [--sign-with KEY] [--remote URL] [--allow-leak]
  commitguard approve   --batch <id> <id> ... [--sign-with KEY] [--remote URL]
  commitguard reject    <proposal_id> [--sign-with KEY] [--remote URL] --reason "..."
  commitguard reconcile <proposal_id>
  commitguard new-agent-key <agent-name>
  commitguard review-server            (the reviewer process of a broker deployment)

Local mode works on the database directly with this machine's reviewer token. With
--remote, decisions go to a review-server that holds the token; this machine needs only
the signing key (with COMMITGUARD_APPROVAL_SIGNERS set there, nothing else can approve).
With the GitHub backend the reviewer is the owner of COMMITGUARD_REVIEWER_GITHUB_TOKEN;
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
                                       os.environ.get("COMMITGUARD_GITHUB_REPOS", "").split(","))
    if "jira" in names:
        jira = JiraReviewerTracker(os.environ.get("COMMITGUARD_JIRA_URL", ""),
                                   os.environ.get("COMMITGUARD_REVIEWER_JIRA_EMAIL", ""),
                                   os.environ.get("COMMITGUARD_REVIEWER_JIRA_TOKEN", ""),
                                   os.environ.get("COMMITGUARD_JIRA_PROJECTS", "").split(","))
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
    args = p.parse_args()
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
    if args.cmd == "review-server":
        import uvicorn

        from .review_server import review_app
        app = review_app(args.db, reviewer_tracker, os.environ.get("COMMITGUARD_APPROVAL_SIGNERS", ""))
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
        return ReviewerClient(conn, SqliteReviewerTracker(conn), "viewer").pending()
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
