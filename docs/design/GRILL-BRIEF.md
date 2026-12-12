# CommitGuard — design brief for adversarial review (round 1, 12 Dec 2026)

CommitGuard is an open-source MCP server (Python, PyPI `commitguard-mcp`, repo bharathg217/commitguard)
that sits between any MCP-capable AI agent and an issue tracker (GitHub Issues, Jira Cloud; a local
SQLite demo tracker for trying it). Code is in `src/commitguard/`, tests in `tests/`.

## What exists today (branch `jira-support`, all tests passing)

1. **Narrow tool surface.** Agent tools: `search_issues`, `get_issue`, `add_comment`, `propose_update`,
   `list_my_proposals`. There is no tool that changes a field.
2. **HTTP allowlist per client.** The agent-side HTTP client can only send: GitHub GET issue, GET comments,
   GET search, GET repo metadata, POST comment; Jira GET issue, GET comments, GET search/jql, POST comment.
   Redirects are never followed. Repo / project allowlists are enforced on every id.
3. **Proposals + human review.** Field changes (owner, due_date, status, title) become proposals with a
   rationale and evidence. A reviewer process (separate module `review.py`, never imported by the server;
   a test enforces this) approves or rejects with its own token. Reviewer identity = owner of the
   reviewer token (GitHub `/user`, Jira `/myself`).
4. **State-bound approval (drift check).** Each proposal stores the issue's values at proposal time for
   the changed fields. Approval re-reads the issue; if any of those values changed, approval is refused.
   Approval is claimed with a conditional UPDATE (one winner). GitHub has no conditional write, so there is
   a small re-read-to-write window (documented).
5. **Comment hygiene.** Lines starting with a slash command are refused; @mentions are wrapped in code so
   nobody is notified. Jira comments are sent as literal ADF text nodes.
6. **Search injection guard.** GitHub search qualifiers and boolean operators are stripped from agent text
   and the query is always scoped to the allowlisted repos; results outside the allowlist are dropped.
   JQL: agent text reduced to word characters, always `project in (<allowlist>) AND text ~ "<words>"`.
7. **Leak guard (new today).** Every issue is labelled by audience: a public GitHub repo is `public`
   (visibility looked up; unknown = private, fail closed), a private repo is `github:owner/repo`, a Jira
   project is `jira:<site>/<KEY>` (never public). The server records every label the agent has read from
   (via get or search results). A comment is posted directly only if everything read was public or from
   the comment's own audience; otherwise it is held as a proposal and posted only if a reviewer approves.
   Tracking is per AgentClient instance (per server process today).
8. **Caps and expiry.** Max 3 pending proposals per issue (held comments count), 7-day expiry, audit log of
   every action in SQLite.
9. **Daily automated watch + red team** (scheduled Claude task): writes findings and new tests; any code
   fix goes in a separate "GUARD CHANGE" PR for the owner to review. It treats fetched web content as data.

## Planned next (design only — grill these hardest)

A. **Approve from GitHub itself.** The agent's proposal is posted to the issue as a comment containing a
   machine-readable block (proposal id, changes, before-values). A human replies `/approve <id>` (or
   `/reject`) in GitHub under their own account. A GitHub Action (triggered on `issue_comment`) holds the
   reviewer token as a repo secret, checks: commenter is in an allowed-reviewer list and is not the agent's
   account; the proposal comment was not edited after the approval; the issue still holds the
   before-values; then applies. The reviewer token never sits on the developer laptop where a coding agent
   with a shell runs. Jira equivalent later via Automation.
B. **Speed: verified instant apply.** If a proposal cites evidence CommitGuard can check by API (e.g. "PR #8
   merged and linked to this issue"), apply without a human.
C. **Speed: owner-defined rules** (e.g. due date ±2 days) applied instantly, with cumulative caps per issue
   per week.
D. **One-click undo** of any applied change (re-checks state; reverses the field, not side effects such as
   notifications or Jira automations).
E. **Batch approval** for low-risk items only; anything with drift or a leak flag needs its own approval.
F. **Allowed flows** for the leak guard (e.g. private repo X may post to public repo Y).
G. **Startup warning** when other GitHub/Jira tools are configured in the same client (CommitGuard only
   guards its own path).

## Claims we intend to make publicly

- "Your agent can't change owner, due date, status or title without a person approving it" (when
  CommitGuard is the agent's only path to the tracker and the reviewer credential is out of its reach).
- "Approval is bound to the issue's state: if anyone changes the issue after the proposal, approval is
  refused."
- "Private content can't be posted somewhere more public without a person approving it" (same condition).
- "Works with any MCP-capable AI tool; tested with Claude Code, Claude Desktop, VS Code Copilot, Cursor,
  Windsurf, Zed, Cline, Continue."
- "Plain code, no model judgement in the guard."

## Known limits we already state

Guards only its own path; GitHub re-read-to-write window; single SQLite queue; reviewer identity is the
token owner, not proof a human clicked (fix A addresses this); leak guard can over-hold.
