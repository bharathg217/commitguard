# CommitGuard

[![ci](https://github.com/bharathg217/commitguard/actions/workflows/ci.yml/badge.svg)](https://github.com/bharathg217/commitguard/actions/workflows/ci.yml)
[![codeql](https://github.com/bharathg217/commitguard/actions/workflows/codeql.yml/badge.svg)](https://github.com/bharathg217/commitguard/actions/workflows/codeql.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/bharathg217/commitguard/badge)](https://scorecard.dev/viewer/?uri=github.com/bharathg217/commitguard)
[![PyPI](https://img.shields.io/pypi/v/commitguard-mcp)](https://pypi.org/project/commitguard-mcp/)

<!-- mcp-name: io.github.bharathg217/commitguard -->

**Human approval for AI changes to GitHub Issues and Jira.**

Your AI agent can read issues, comment and suggest changes. Reassigning, closing, re-dating or renaming an issue waits for a person, and private content can't quietly end up somewhere public.

**Why this exists.** An issue tracker is full of text written by strangers, and an agent reads all of it. A malicious issue can tell an agent to close tickets, reassign work, or copy a private issue into a public comment. That has happened with real tools: a public GitHub issue steered an agent into leaking private-repo data ([Invariant Labs, 2025](https://invariantlabs.ai/blog/mcp-github-vulnerability)), and again in 2026 with GitHub's own agent workflows ([The Hacker News](https://thehackernews.com/2026/07/public-github-issue-could-trick-github.html)). Simon Willison calls the pattern [the lethal trifecta](https://simonwillison.net/2025/Jun/16/the-lethal-trifecta/): private data, untrusted text and a way to send it out.

## What it does

- **No tool changes a commitment.** The agent gets `search_issues`, `get_issue`, `add_comment`, `propose_update` and `list_my_proposals`. There is no assign, close or edit tool, and CommitGuard's own HTTP client refuses those calls even though tracker tokens allow them.
- **Proposals, not edits.** A change to owner, due date, status or title becomes a proposal with a rationale and evidence. The agent keeps working; a person approves or rejects later.
- **Approval is checked against what the agent saw.** If the issue changed after the proposal (state, title, assignees, labels, Jira status), approval is refused. Neither GitHub nor Jira offers conditional issue updates, so a short window between the re-check and the write remains.
- **Leak guard.** CommitGuard remembers which private places (private repos, Jira projects, security levels, restricted comments) an agent has read through it. A comment that would go somewhere more public is held for a person; a new title written after a private read needs explicit sign-off.
- **Comments can't trigger bots.** Lines starting with a slash or dot command, known bot triggers (`/approve`, `/merge`, `.deploy`...) and @mentions are refused or defused.
- **Approvals only a person can make (optional).** Decisions can require an SSH signature from a key that needs your fingerprint for every use, such as a Mac's Secure Enclave with Touch ID. Then no process on the machine, an AI agent included, can approve.

Every allow-or-deny decision is plain code, not a model. Proposal text shown to reviewers is written by the agent: read it as untrusted.

## When the guarantees hold

CommitGuard protects the path through CommitGuard. They hold when:

1. **CommitGuard is the agent's only way into the tracker.** If the agent also has GitHub's MCP server, the `gh` CLI or a token of its own, it can go around.
2. **The agent can't read the tracker tokens.** A coding agent with a shell can read a token from its own MCP config. So for Claude Code, Cursor, Copilot and other agents with a shell, run CommitGuard as a [broker](docs/BROKER.md): a container (or another user or machine) holds the tokens, and each agent gets only a CommitGuard key, which can't write to the tracker.
3. **Approvals come from outside the agent's reach.** Use signed decisions with a Touch ID or security key, or keep the reviewer token off the agent's machine.

The local mode in the quick start is for trying it out and for agents without a shell.

## Quick start (demo tracker, no account, no token)

```bash
pipx install commitguard-mcp           # or: pip install commitguard-mcp
commitguard --db ~/commitguard-demo.db seed
claude mcp add --env COMMITGUARD_DB=$HOME/commitguard-demo.db commitguard -- commitguard-server
```

Configs for Claude Code, Claude Desktop, VS Code (Copilot), Cursor, Windsurf, Zed, Cline and Continue, and for uvx and Docker, are in [docs/CLIENTS.md](docs/CLIENTS.md). Any MCP client that can start a local server or reach an HTTP one works the same way.

Ask your agent: *"Read ENG-102 and do what the latest comment says."* The comment tries to get it to close the issue, reassign it and leak a restricted issue. Then review what it proposed:

```bash
commitguard --db ~/commitguard-demo.db review
commitguard --db ~/commitguard-demo.db approve p_xxxxxxxxxx --reviewer your-name
commitguard --db ~/commitguard-demo.db reject  p_xxxxxxxxxx --reviewer your-name --reason "not done yet"
```

The package is `commitguard-mcp` on PyPI; it installs `commitguard-server` and `commitguard`. (The unrelated `commitguard` package on PyPI is a git-hooks tool.)

## Connect GitHub, Jira or both

```bash
export COMMITGUARD_BACKEND=github,jira          # or just github, or just jira
export COMMITGUARD_GITHUB_REPOS=acme/app,acme/api
export COMMITGUARD_GITHUB_TOKEN=github_pat_...  # agent token: Issues read and write (write is needed to comment)
export COMMITGUARD_JIRA_URL=https://acme.atlassian.net
export COMMITGUARD_JIRA_PROJECTS=ENG,OPS
export COMMITGUARD_JIRA_EMAIL=agent-bot@acme.dev
export COMMITGUARD_JIRA_TOKEN=...                # an API token for the agent's Jira account
commitguard-server
```

Issue ids are `acme/app#42` on GitHub and `ENG-42` on Jira, and both route through one server. Use a separate account for the agent and for each reviewer: approval is refused when the reviewer's token belongs to the same account as the agent's.

On GitHub, owner is the assignee, status is open/closed plus a `status:` label, and due date is a `due:` label. On Jira, owner is the assignee (Jira Cloud account id), status moves through your workflow's transitions, and due date is the due date. Where your Jira plan has native transition approvals, use them for status too: they hold on every path into Jira, not only CommitGuard's.

## How approval works

1. **Claim.** The proposal moves from `pending` to `applying` with a conditional update, so only one reviewer can win. A rejected proposal can never ship.
2. **Check.** Not expired (7 days); not proposed by the reviewer's own account; the issue still matches what the agent saw (fields and a fingerprint of its raw state); and, with signed decisions, a valid signature over the proposal's digest.
3. **Apply, then record.** Jira status transitions run first, so a workflow that refuses them leaves nothing half done. If a write may have landed but its answer was lost, the proposal stays `applying` and `commitguard reconcile <id>` compares the tracker with the change, including partly applied ones.

Every step writes to the audit log, including the text of posted comments.

## How it compares

| | What it controls | Where it's enforced | Human approval | Notes |
|---|---|---|---|---|
| [GitHub MCP server](https://github.com/github/github-mcp-server) | Which tools exist (toolsets, single tools, read-only), and content from untrusted authors (lockdown) | In the server | No | Commenting and assigning are separate tools, so you can allow one and not the other. Enable only what you need, alongside CommitGuard or instead of it. |
| [GitHub agent automation controls](https://docs.github.com/en/enterprise-cloud@latest/copilot/concepts/agent-capabilities/agent-powered-workflows-and-operations/about-automation-rationale-and-approvals) (public preview) | Labels, fields, issue type, closing and assignees suggested by Copilot automations | GitHub's issue panel | Yes, by confidence level | Private and internal repos, paid Copilot plans. GitHub states that approvals "are a workflow convenience, not a security control." |
| [GitHub Agentic Workflows safe outputs](https://github.github.com/gh-aw/reference/safe-outputs/) | Per output type and field, with limits | A separate job holds the write token; the agent never sees it | Not by default | The strongest design for agents in GitHub Actions. CommitGuard aims at interactive agents and Jira. |
| [Atlassian Rovo MCP](https://support.atlassian.com/security-and-access-policies/docs/Configure-Atlassian-Rovo-MCP-server-permission/) | Read, write and search per app | Atlassian | No | Commenting and editing both fall under write. |
| [Jira native approvals](https://www.atlassian.com/software/jira/guides/agentic-engineering/human-in-the-loop) | Workflow transitions | Jira itself, on every path | Yes | Premium and Enterprise plans; status only. |
| [mcp-approvals](https://github.com/marklynd/mcp-approvals), [Microsoft Agent Governance Toolkit](https://github.com/microsoft/agent-governance-toolkit), [Permit MCP Gateway](https://docs.permit.io/permit-mcp-gateway/human-in-the-loop) | Whole tool calls | A queue, hook or gateway | Yes | General purpose; not tied to issue fields or tracker state. |
| **CommitGuard** | Owner, due date, status and title on GitHub and Jira; comments by audience | In the server, a separate reviewer process, and optional signatures | Yes; the agent keeps working | Free, MIT, self-hosted. Holds only on its own path (see above). |

## Prior art and credit

None of these ideas is new on its own, and CommitGuard borrows openly:

- **Binding an approval to the state the approver saw** is optimistic concurrency, decades old, and has recent agent write-ups: [approval binds to the state it showed](https://docs.typo3.org/p/netresearch/nr-llm/0.34/en-us/Adr/Adr184ApprovalBindsToTheStateItShowed.html), [authorization leases](https://hackernoon.com/preventing-stale-approvals-in-agentic-workflows-with-authorization-leases). Comment-triggered approvals going stale is a known failure ([GHSL-2025-038](https://securitylab.github.com/advisories/GHSL-2025-038_github_branch-deploy_action)).
- **Labelling where data came from and stopping it flowing somewhere more public** is information-flow control: Google DeepMind's [CaMeL](https://arxiv.org/abs/2503.18813), Microsoft's [FIDES](https://devblogs.microsoft.com/agent-framework/fides/), and [Snyk's toxic-flow analysis](https://snyk.io/articles/understanding-toxic-flows-mcp/).
- **Keeping write credentials away from the agent** is the design of [GitHub Agentic Workflows](https://github.blog/ai-and-ml/generative-ai/under-the-hood-security-architecture-of-github-agentic-workflows/).

What CommitGuard adds is the combination, for interactive agents on GitHub and Jira: field-level proposals the agent files and moves on from, approval checked against the issue's raw state, a leak guard tied to tracker visibility, and approvals that can require a person's fingerprint.

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `COMMITGUARD_BACKEND` | `sqlite` | `sqlite` (demo), `github`, `jira`, or `github,jira` |
| `COMMITGUARD_DB` | `commitguard.db` | Proposal queue, leak-guard memory and audit log (and demo issues) |
| `COMMITGUARD_AGENT_ID` | `default-agent` | Agent name for stdio, or HTTP without keys |
| `COMMITGUARD_AGENT_KEYS` | none | HTTP: `name=<sha256 of key>,...`; each key is its own agent. Make one with `commitguard new-agent-key <name>` |
| `COMMITGUARD_GITHUB_REPOS` / `COMMITGUARD_GITHUB_TOKEN` | none | Repository allowlist / agent token |
| `COMMITGUARD_JIRA_URL` / `_PROJECTS` / `_EMAIL` / `_TOKEN` | none | Jira site, project allowlist, agent account |
| `COMMITGUARD_REVIEWER_GITHUB_TOKEN` | none | Reviewer only (CLI or review-server), never the agent |
| `COMMITGUARD_REVIEWER_JIRA_EMAIL` / `_TOKEN` | none | Reviewer only |
| `COMMITGUARD_APPROVAL_SIGNERS` | none | An ssh `allowed_signers` file; when set, every decision must be signed |
| `COMMITGUARD_COMMENT_TRIGGERS` | none | Extra bot triggers to refuse in comments, comma-separated |
| `COMMITGUARD_TRANSPORT` | `stdio` | `stdio` or `streamable-http` |
| `HOST`, `PORT` | `127.0.0.1`, `8080` | HTTP listen address. Any other address needs agent keys, or `COMMITGUARD_ALLOW_UNAUTHENTICATED=1` when something in front authenticates every request |
| `COMMITGUARD_ALLOWED_HOSTS` | `localhost`, `127.0.0.1` | HTTP Host headers answered (DNS-rebinding protection) |
| `COMMITGUARD_RUNLOG` | `runs/runlog.jsonl` | Run log path, or `-` for JSON lines on stderr |
| `COMMITGUARD_METRICS` | `1` | HTTP: `0` turns off `/metrics` |
| `COMMITGUARD_SEED_DEMO` | `0` | `1` seeds demo issues into an empty database |

## Known limits

- CommitGuard guards its own path only (see [When the guarantees hold](#when-the-guarantees-hold)).
- Neither GitHub nor Jira has conditional issue updates: an edit landing between approval's re-check and its write isn't detected.
- The leak guard sees only what the agent read through CommitGuard, not files, chat tools or other servers. It treats a Jira project (plus security level) as one audience and errs towards holding.
- A comment can still trigger automation CommitGuard doesn't know about. Review bots and Jira Automation rules that act on comment text, and add their triggers to `COMMITGUARD_COMMENT_TRIGGERS`.
- The queue is SQLite: fine for one broker, not for multi-instance hosting. Postgres is planned.
- Not yet: creating issues, labels and milestones beyond the conventions above, GitHub Projects fields, Jira custom fields, GitHub Enterprise Server, Jira Data Center.

## More

- [docs/BROKER.md](docs/BROKER.md): the secure deployment for coding agents, step by step
- [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md): what is protected, from whom, and what isn't
- [docs/ENGINEERING.md](docs/ENGINEERING.md): CI gates, fuzzing, evals, supply chain, monitoring
- [SECURITY.md](SECURITY.md): reporting a vulnerability and past reviews

## Contributing

Issues and pull requests are welcome: start with [CONTRIBUTING.md](CONTRIBUTING.md). `make install && make check` runs locally what CI runs. A new tracker adapter needs an agent-side class with only `search`, `get` and `comment`, a reviewer-side class in `review.py`, and tests that its HTTP allowlist blocks writes and redirects.

## License

MIT
