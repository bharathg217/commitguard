"""Human review CLI: seed demo data, list pending proposals, approve or reject.

  commitguard seed
  commitguard review
  commitguard approve <proposal_id> --reviewer <name>
  commitguard reject  <proposal_id> --reviewer <name> --reason "..."
  commitguard reconcile <proposal_id> --reviewer <name>

With the GitHub backend the reviewer is the owner of COMMITGUARD_REVIEWER_GITHUB_TOKEN;
--reviewer is ignored in favour of that verified identity.
"""

from __future__ import annotations

import argparse
import json
import os
import sys

from .demo import DEMO_ISSUES, seed
from .review import (
    GitHubReviewerTracker,
    JiraReviewerTracker,
    ReviewerClient,
    RoutedReviewerTracker,
    SqliteReviewerTracker,
)
from .store import connect


def main() -> None:
    p = argparse.ArgumentParser(prog="commitguard")
    p.add_argument("--db", default=os.environ.get("COMMITGUARD_DB", "commitguard.db"))
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("seed")
    k = sub.add_parser("new-agent-key", help="make a key for one agent of a shared HTTP server")
    k.add_argument("agent_name")
    sub.add_parser("review")
    for name in ("approve", "reject", "reconcile"):
        s = sub.add_parser(name)
        s.add_argument("proposal_id")
        s.add_argument("--reviewer", default=os.environ.get("USER") or os.environ.get("USERNAME", ""))
        if name == "reject":
            s.add_argument("--reason", default="")
        if name in ("approve", "reject"):
            s.add_argument("--sign-with", metavar="KEY",
                           help="SSH key (or its .pub, for a key held by an agent such as Secretive) to sign "
                                "the decision; required when COMMITGUARD_APPROVAL_SIGNERS is set")
        if name == "approve":
            s.add_argument("--allow-leak", action="store_true",
                           help="approve a title written after the agent read somewhere more private")
    args = p.parse_args()
    conn = connect(args.db)

    def reviewer_tracker():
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
    if args.cmd == "seed":
        seed(conn)
        print(f"Seeded {len(DEMO_ISSUES)} issues into {args.db}")
        return
    if args.cmd == "review":
        rows = ReviewerClient(conn, SqliteReviewerTracker(conn), "viewer").pending()
        print(json.dumps(rows, indent=2) if rows else "No pending proposals.")
        return
    try:
        reviewer = ReviewerClient(conn, reviewer_tracker(), args.reviewer)
        signature = None
        if getattr(args, "sign_with", None):
            from .review import sign_decision
            signature = sign_decision(args.cmd, args.proposal_id, reviewer.digest(args.proposal_id),
                                      os.path.expanduser(args.sign_with))
        action = {"approve": lambda: reviewer.approve(args.proposal_id, allow_leak=args.allow_leak,
                                                      signature=signature),
                  "reject": lambda: reviewer.reject(args.proposal_id, args.reason, signature=signature),
                  "reconcile": lambda: reviewer.reconcile(args.proposal_id)}[args.cmd]
        result = action()
    except (ValueError, PermissionError, LookupError) as exc:
        # A refusal is the guarantee working, not a crash: say why, in one line, and exit non-zero.
        print(f"refused: {exc}", file=sys.stderr)
        raise SystemExit(1) from None
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
