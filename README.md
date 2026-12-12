# CommitGuard

[![ci](https://github.com/bharathg217/commitguard/actions/workflows/ci.yml/badge.svg)](https://github.com/bharathg217/commitguard/actions/workflows/ci.yml)
[![codeql](https://github.com/bharathg217/commitguard/actions/workflows/codeql.yml/badge.svg)](https://github.com/bharathg217/commitguard/actions/workflows/codeql.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/bharathg217/commitguard/badge)](https://scorecard.dev/viewer/?uri=github.com/bharathg217/commitguard)
[![PyPI](https://img.shields.io/pypi/v/commitguard-mcp)](https://pypi.org/project/commitguard-mcp/)

<!-- mcp-name: io.github.bharathg217/commitguard -->

**Human approval for AI changes to GitHub Issues and Jira** (github.com, GitHub Enterprise Cloud and Server, Jira Cloud and Data Center).

Your AI agent can read issues, comment and suggest changes. Reassigning, closing, re-dating or renaming an issue waits for a person, and a comment that could carry private content the agent read through CommitGuard waits for a person before going anywhere more public.

**Why this exists.** An issue tracker is full of text written by strangers, and an agent reads all of it. A malicious issue can tell an agent to close tickets, reassign work, or copy a private issue into a public comment. That has happened with real tools: a public GitHub issue steered an agent into leaking private-repo data ([Invariant Labs, 2025](https://invariantlabs.ai/blog/mcp-github-vulnerability)), and again in 2026 with GitHub's own agent workflows ([The Hacker News](https://thehackernews.com/2026/07/public-github-issue-could-trick-github.html)). Simon Willison calls the pattern [the lethal trifecta](https://simonwillison.net/2025/Jun/16/the-lethal-trifecta/): private data, untrusted text and a way to send it out.

## What it does

- **No tool changes a commitment.** The agent gets `search_issues`, `get_issue`, `add_comment`, `propose_update`, `list_my_proposals` and `propose_release` (which only reads GitHub and files a release for a person to approve). There is no assign, close or edit tool, and CommitGuard's own HTTP client refuses those calls even though tracker tokens allow them.
- **Proposals, not edits.** A change to owner, due date, status or title becomes a proposal with a rationale and evidence. The agent keeps working; a person approves or rejects later.
- **Approval is checked against what the agent saw.** If the issue changed after the proposal (state, title, assignees, labels, Jira status), approval is refused. Neither GitHub nor Jira offers conditional issue updates, so a short window between the re-check and the write remains.
- **Leak guard.** For 24 hours, CommitGuard remembers which private places (private repos, Jira projects, security levels, restricted comments) each agent has read through it. A comment that would go somewhere more public is held for a person; a new title written after a private read needs a signed-off acknowledgement. It sees only what the agent read through CommitGuard.
- **Agent comments are inert.** On GitHub, agent text is posted inside a code block it can't close (runs of 64 or more backticks are refused, well under the 255 at which GitHub's parser stops counting), followed by a CommitGuard footer. GitHub renders nothing inside a code block: no images (which load on view and could carry data out), links, HTML, mentions or reference definitions. On Jira Cloud it's posted as a code block too, and on Jira Data Center inside a `{noformat}` block it can't close. After an agent has read anything private, a comment containing a web address, `//` link, `mailto:`, `data:` or email address (checked with HTML entities decoded) is held even inside the same private place.
- **Comments are screened for bot commands.** Command lines (`/close`, `.deploy`, `!approve`, also behind quote or list markers), known bot triggers anywhere in the text (`/approve`, `/merge`...), invisible characters and full-width slashes are refused, because bots read the raw text whatever GitHub renders.
- **Signed approvals (optional).** Decisions can require an SSH signature from a key that needs you to confirm a Touch ID, PIN or security-key prompt for every use. Each signature covers one decision, including any leak sign-off, on one proposal exactly as stored; it expires after 15 minutes and is retired after any failed attempt. The prompt doesn't show which proposal you're signing, so use the key only for CommitGuard and confirm only prompts you started yourself. A FIDO2 security key's signature records whether the key was touched; CommitGuard refuses one made without a touch.
- **Batch approval.** One signature can approve up to 50 proposals you reviewed together (`commitguard approve --batch ID ID ... --sign-with KEY`). The signature names every proposal with its digest (batches need SSH signing; passkeys confirm one proposal each), and each proposal then goes through every check a single approval does. Proposals with a leak flag (held comments, titles written after a private read) are refused in a batch and need their own decision. One refusal doesn't stop the rest, and the result lists each proposal.
- **Passkey approvals (optional).** With `pip install 'commitguard-mcp[passkeys]'`, the review-server serves a review page where you approve or reject from any phone or browser with Face ID, a fingerprint, Windows Hello, an Android screen lock or a security key. Each confirmation requires user verification and covers the same thing an SSH signature does: one decision on one proposal exactly as stored, single-use, for 15 minutes. Enrolling a passkey needs a one-time code shown only on the broker's terminal. Passkey decisions are one proposal at a time (batch approval needs an SSH signature), and a passkey alone never allows approval from the agent's own tracker account. See [docs/PASSKEYS.md](docs/PASSKEYS.md), including what that does and doesn't stop.

- **Release gate (new).** One person's approval deploys a release, bound to the environment, commit, artifact digests and check results. Approval and the deploy both re-read GitHub, and anything different refuses the release. Production is never approved in a batch or by policy. Works with GitHub's custom deployment protection rules, and on every plan with a gate step in the workflow. See [Release gate](#release-gate).

Every allow-or-deny decision is plain code, not a model. Proposal text shown to reviewers is written by the agent: read it as untrusted.

## When the guarantees hold

CommitGuard protects the path through CommitGuard. They hold when:

1. **CommitGuard is the agent's only way into the tracker.** If the agent also has GitHub's MCP server, the `gh` CLI, a browser session or a token of its own, it can go around.
2. **The agent can't reach CommitGuard's secrets or state.** A coding agent with a shell can read a token from its own MCP config, and edit a local database. So for Claude Code, Cursor, Copilot and other agents with a shell, run CommitGuard as a [broker](docs/BROKER.md): a container (or another user or machine) holds the tracker tokens, the database and the `allowed_signers` file, and each agent gets only a CommitGuard key, which can read and comment but can't change issue fields.
3. **Approvals come from outside the agent's reach.** The reviewer token isn't on the agent's machine, and with signed decisions the agent can't reach your signing key's socket.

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

## Supported trackers

| Tracker | Setting | Oldest version | Notes |
|---|---|---|---|
| GitHub.com, including GitHub Enterprise Cloud on github.com | default (`COMMITGUARD_GITHUB_API_URL` unset, or `https://api.github.com`) | n/a | |
| GitHub Enterprise Cloud with data residency (GHE.com) | `COMMITGUARD_GITHUB_API_URL=https://api.SUBDOMAIN.ghe.com` | n/a | |
| GitHub Enterprise Server | `COMMITGUARD_GITHUB_API_URL=https://HOST/api/v3` | 3.20 | 3.20 is the oldest release GitHub still supports (3.19 closed down on 9 December 2026). The endpoints CommitGuard uses are in the 3.20 REST docs, which support API version `2022-11-28` |
| Jira Cloud | default (`COMMITGUARD_JIRA_FLAVOR` unset, or `cloud`) | n/a | REST v3, email + API token |
| Jira Data Center (and Jira Server) | `COMMITGUARD_JIRA_FLAVOR=datacenter` | 10.3 | REST v2 with a personal access token. 10.3 LTS is the oldest Data Center release Atlassian still supports. The endpoints were checked against Atlassian's Jira Server REST reference (the 8.4 edition); personal access tokens need 8.14 or later. Jira Server is past its end of support |

The self-hosted and data-residency trackers (GitHub Enterprise Server, GHE.com, Jira Data Center) have been tested against fakes that model their APIs, not against live servers. The fakes follow the vendors' current API documentation; report anything that behaves differently on your instance.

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

Issue ids are `acme/app#42` on GitHub and `ENG-42` on Jira, and both route through one server. Use a separate account for the agent and for each reviewer: approval is refused when the reviewer's token belongs to the same account as the agent's (unless decisions are signed with a key that shows a person acted, see [One account for the agent and you](#one-account-for-the-agent-and-you)), and if the agent token's account can't be read (GitHub `/user`, Jira `/myself`), nothing is filed. The agent token must therefore be a user or bot-account token; GitHub App installation tokens aren't supported yet. The reviewer account needs triage access on GitHub, or assignee and label changes are silently dropped (CommitGuard detects this and doesn't record them as approved).

On GitHub, owner is the assignee, status is open/closed plus a `status:` label, and due date is a `due:` label. On Jira, owner is the assignee (Jira Cloud account id), status moves through your workflow's transitions, and due date is the due date. Where your Jira plan has native transition approvals, use them for status too: Jira's workflow enforces them, not only on CommitGuard's path.

### GitHub Enterprise Server and GHE.com

```bash
export COMMITGUARD_GITHUB_API_URL=https://ghes.example.com/api/v3   # or https://api.acme.ghe.com
```

The agent server and the reviewer (CLI or review-server) both read it. Only three shapes are accepted: `https://api.github.com`, `https://api.SUBDOMAIN.ghe.com` and `https://HOST[:PORT]/api/v3` with a DNS host name; plain `http`, user names or passwords in the URL, queries, fragments, percent-encoding and any other path are refused at start-up, because the token is sent there.

The same `owner/repo#7` can exist on github.com and on your server, so CommitGuard names the host wherever it matters:

- Leak-guard audiences include it (`github:github.com/acme/app`, `github:ghes.example.com/acme/app`). A "public" repository on GitHub Enterprise Server is visible to whoever can use that server, which isn't who can read a public repository on github.com, so it counts as one audience for the whole server (`github:ghes.example.com`), never as public: a comment carrying what the agent read there is held before it goes to github.com, or to a private repository on the server.
- Account names include it for GitHub Enterprise Server and GHE.com (`github@ghes.example.com#octocat`), and approval is refused when the reviewer is set up for a different host from the one the proposal was filed on.

### Jira Data Center

```bash
export COMMITGUARD_JIRA_FLAVOR=datacenter
export COMMITGUARD_JIRA_URL=https://jira.example.com        # a context path is fine: https://example.com/jira
export COMMITGUARD_JIRA_PROJECTS=ENG,OPS
export COMMITGUARD_JIRA_TOKEN=...                         # a personal access token for the agent's account
export COMMITGUARD_REVIEWER_JIRA_TOKEN=...                # the reviewer's personal access token (reviewer side only)
```

No email is needed: the token is sent as a Bearer token. The flavor is a setting, not detected from the server's `/serverInfo`: it decides how the token is sent and how agent text is made inert, so it shouldn't depend on what a server (or something pretending to be one) says about itself. With `datacenter`, `*.atlassian.net` sites are refused.

On Data Center, owner is the assignee's user name (for example `priya.k`), set through Jira's assign endpoint; the account behind a token is its user key, which doesn't change when a user is renamed. Agent comments are posted as wiki markup inside a `{noformat}` block, which Jira shows as plain text (no macros such as `{html}` or `{iframe}`, links, images or formatting); text containing `{noformat` (any case, with spaces or parameters) is refused so it can't close the block, and so is `[~`, because Jira has looked for user mentions even inside `{noformat}` ([JRASERVER-28146](https://jira.atlassian.com/browse/JRASERVER-28146), closed as Won't Fix). Audiences name the host, port and context path (`jira:jira.example.com/ENG`), so two Jira sites are never one place. On Jira Service Management projects, and on projects whose type Jira doesn't report, a comment counts as visible to customers, and reading any comment there counts as reading a restricted one, because internal comments can't be told apart in the comment list.

## How approval works

1. **Claim.** The proposal moves from `pending` to `applying` with a conditional update, so only one reviewer can win. A rejected proposal can never ship.
2. **Check.** Not expired (7 days); the agent's account is known and isn't the reviewer's (or the same account is allowed by a signature that shows a person acted, below); the issue still matches what the agent saw: the proposed fields plus a fingerprint of state, title, labels and assignees (GitHub) or status, assignee, due date, title and security level (Jira); and, with signed decisions, a valid signature over the proposal's digest. Edits to other parts of the issue, such as the body, don't block approval.
3. **Apply, verify, then record.** Jira status transitions run first, so a workflow that refuses them leaves nothing half done. After writing, the issue is re-read to confirm the change landed. If a write may have landed but its answer was lost, or didn't take effect, the proposal stays `applying` and `commitguard reconcile <id>` compares the tracker with the change, including partly applied ones.

Every step writes to the audit log, including the text of posted comments.

### One account for the agent and you

If the agent and you have only one GitHub or Jira account between you (a solo developer, say), approval by that account is allowed only when decisions are signed (`COMMITGUARD_APPROVAL_SIGNERS` set) and the signature shows a person acted. Without signing, same-account approval is refused as before.

| Signing key | Same account allowed? | Why |
|---|---|---|
| FIDO2 security key (`ed25519-sk` or `ecdsa-sk`: YubiKey or any FIDO2 key) | Yes | The key sets a user-presence flag in each signature only when it is touched, and the flag is covered by the signature. CommitGuard checks it (`ssh-keygen -Y verify` doesn't, as of OpenSSH 9.6). This is proof, and works on Windows, Linux and macOS with an OpenSSH build that supports security keys. |
| A key that needs Touch ID, a PIN or similar for every signature but can't show it in the signature (for example a Secure Enclave key made with Secretive on a Mac, or a smart-card key with a touch-always policy) | Only if you list its fingerprint in `COMMITGUARD_TOUCH_KEYS` | This is your **declaration**, not proof: an ordinary signature looks the same whether or not the key asked you. List only keys you made to require a person for every signature. |
| A key file (`~/.ssh/id_ed25519` and similar) | No | An agent on the same machine could use the file as easily as you can. The refusal says so and how to fix it: a security key, a declared Touch ID or PIN key, or a second tracker account for the agent. |

`COMMITGUARD_TOUCH_KEYS` is a comma-separated list of fingerprints, exactly as `ssh-keygen -lf key.pub` prints them (`SHA256:...`). A malformed entry stops the review-server from starting (and the CLI from deciding) rather than being ignored. Set it where `COMMITGUARD_APPROVAL_SIGNERS` is set (the broker's review-server), out of the agent's reach. Each same-account approval is audited with the reason it was allowed (`fido-user-presence` or `declared-touch-key`) and the key's fingerprint.

A [passkey](docs/PASSKEYS.md) confirmation doesn't allow same-account approval, even with user verification: a passkey created by software can report user verification with no one present, and the server can't tell. With one account, approve with an SSH signature as above (the review page still works for rejecting, and for approving when the agent has its own account).

One account means the agent's tracker token can also do anything you can on the tracker. That is safe only when the agent can't read its token, so use one account only with a [broker](docs/BROKER.md).

## Release gate

A release proposal names the target environment, repository, exact commit SHA (and the ref that must still point at it), artifact digests (`registry/name@sha256:...`), the required checks with their conclusions when it was filed, and who asked (an agent, a pipeline or a GitHub deployment). The proposal digest covers all of it, so an SSH-signed or passkey decision approves exactly that.

- **Checked twice.** At approval, and again when the deploy claims the approval, CommitGuard re-reads GitHub: the ref still points at the commit, every required check is still green on it, and no check on it is red. The claim must name the same repository, environment, commit and digests, within 15 minutes, once. A swapped build, a new commit, a re-run that turned red or another environment refuses the release for good (new nonce, audited, any waiting GitHub run rejected).
- **Production needs a person.** Every environment is production unless listed in `COMMITGUARD_RELEASE_NONPROD_ENVS` (names containing `prod` always are). Production releases need a signed or passkey decision of their own: never an unsigned approval, a batch or policy auto-approval. Non-production environments can be batch-approved, or auto-approved by `COMMITGUARD_RELEASE_AUTO_APPROVE` after the same checks.
- **GitHub Actions, two ways.** As a [custom deployment protection rule](https://docs.github.com/en/actions/how-tos/deploy/configure-and-manage-deployments/create-custom-protection-rules) (a GitHub App: the review-server checks the webhook's HMAC signature, drops replays, files the proposal and approves or rejects the run when a person decides). GitHub's custom rules are in public preview, and work in public repositories on every plan but need GitHub Enterprise for private ones. On every plan, a gate step (`commitguard release wait`, or the composite action in [`release-gate/`](release-gate/action.yml)) files the release, waits for the decision, claims it and outputs the approved SHA and digest for the deploy step, failing closed on any mismatch.
- **Agents only propose.** `propose_release` reads the ref and checks with GET requests only and files a pending proposal; nothing on the agent side can approve, claim or answer GitHub.
- **One audit chain.** Ticket, pull request, commit, release proposal, decision and deploy are linked; `commitguard release trail ENG-12` prints them.

The workflow step is cooperative: whoever can edit a workflow can leave it out, unless the deploy credentials are only reachable by the gated job. Setup, guarantees, limits and plan details: [docs/RELEASES.md](docs/RELEASES.md). The release gate has been tested against a fake of GitHub's API, not against live GitHub.

## How it compares

| | What it controls | Where it's enforced | Human approval | Notes |
|---|---|---|---|---|
| [GitHub MCP server](https://github.com/github/github-mcp-server) | Which tools exist (toolsets, single tools, read-only), and a best-effort filter on content from untrusted authors in public repos (lockdown) | In the server | No | Commenting and assigning are separate tools, so you can allow one and not the other. Enable only what you need, alongside CommitGuard or instead of it. |
| [GitHub agent automation controls](https://docs.github.com/en/enterprise-cloud@latest/copilot/concepts/agent-capabilities/agent-powered-workflows-and-operations/about-automation-rationale-and-approvals) (public preview) | Labels, fields, issue type, closing and assignees suggested by Copilot automations | GitHub's issue panel | Yes, by confidence level | Private and internal repos, paid Copilot plans. GitHub states that approvals "are a workflow convenience, not a security control." |
| [GitHub Agentic Workflows safe outputs](https://github.github.com/gh-aw/reference/safe-outputs/) | Per output type and field, with limits | A separate job holds the write token; the agent never sees it | Not by default | The strongest design for agents in GitHub Actions. CommitGuard aims at interactive agents and Jira. |
| [Atlassian Rovo MCP](https://support.atlassian.com/security-and-access-policies/docs/Configure-Atlassian-Rovo-MCP-server-permission/) | Read, write and search per app | Atlassian | No | There's no separate comment permission; Write covers creating and modifying data. |
| [Jira native approvals](https://www.atlassian.com/software/jira/guides/agentic-engineering/human-in-the-loop) | Workflow transitions | Jira's workflow | Yes | Premium and Enterprise plans; status only. |
| [mcp-approvals](https://github.com/marklynd/mcp-approvals) | Actions the agent submits | Advisory: the agent must choose to ask | Yes | Its README says it can't stop an agent from skipping the gate. |
| [Microsoft Agent Governance Toolkit](https://github.com/microsoft/agent-governance-toolkit) | Tool calls, with conditions on arguments | Policy middleware | Yes | General-purpose policy engine; not tied to tracker state. |
| [Permit MCP Gateway](https://docs.permit.io/permit-mcp-gateway/human-in-the-loop) | Whole tool calls | Gateway | Yes | General purpose. |
| **CommitGuard** | Owner, due date, status and title on GitHub and Jira; comments by audience | In the server, a separate reviewer process, and optional signatures | Yes; the agent keeps working | Free, MIT, self-hosted. Holds only on its own path (see above). |

## Prior art and credit

None of these ideas is new on its own, and CommitGuard borrows openly:

- **Binding an approval to the state the approver saw** is optimistic concurrency, decades old, and has recent agent write-ups: [approval binds to the state it showed](https://docs.typo3.org/p/netresearch/nr-llm/0.34/en-us/Adr/Adr184ApprovalBindsToTheStateItShowed.html), [authorization leases](https://hackernoon.com/preventing-stale-approvals-in-agentic-workflows-with-authorization-leases). Comment-triggered approvals going stale is a known failure ([GHSL-2025-038](https://securitylab.github.com/advisories/GHSL-2025-038_github_branch-deploy_action)).
- **Labelling where data came from and stopping it flowing somewhere more public** is information-flow control: Google DeepMind's [CaMeL](https://arxiv.org/abs/2503.18813), Microsoft's [FIDES](https://devblogs.microsoft.com/agent-framework/fides/), and [Snyk's toxic-flow analysis](https://snyk.io/articles/understanding-toxic-flows-mcp/).
- **Keeping write credentials away from the agent** is the design of [GitHub Agentic Workflows](https://github.blog/ai-and-ml/generative-ai/under-the-hood-security-architecture-of-github-agentic-workflows/).

FIDES's own worked example is an issue-triage agent with confidentiality labels, so the leak guard is an application of that idea, not a new one. What CommitGuard adds is the combination, for interactive agents on GitHub and Jira: field-level proposals the agent files and moves on from, approval checked against the issue's raw state, a leak guard tied to tracker visibility, and approvals that can require a person to confirm each one on a hardware-backed key.

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `COMMITGUARD_BACKEND` | `sqlite` | `sqlite` (demo), `github`, `jira`, or `github,jira` |
| `COMMITGUARD_DB` | `commitguard.db` | Proposal queue, leak-guard memory and audit log (and demo issues) |
| `COMMITGUARD_AGENT_ID` | `default-agent` | Agent name for stdio, or HTTP without keys |
| `COMMITGUARD_AGENT_KEYS` | none | HTTP: `name=<sha256 of key>,...`; each key is its own agent. Make one with `commitguard new-agent-key <name>` |
| `COMMITGUARD_GITHUB_REPOS` / `COMMITGUARD_GITHUB_TOKEN` | none | Repository allowlist / agent token |
| `COMMITGUARD_GITHUB_API_URL` | `https://api.github.com` | GHE.com (`https://api.SUBDOMAIN.ghe.com`) or GitHub Enterprise Server (`https://HOST/api/v3`); agent and reviewer |
| `COMMITGUARD_JIRA_URL` / `_PROJECTS` / `_EMAIL` / `_TOKEN` | none | Jira site, project allowlist, agent account (Data Center: no email, `_TOKEN` is a personal access token) |
| `COMMITGUARD_JIRA_FLAVOR` | `cloud` | `cloud` or `datacenter` (Jira Data Center or Server); agent and reviewer |
| `COMMITGUARD_REVIEWER_GITHUB_TOKEN` | none | Reviewer only (CLI or review-server), never the agent |
| `COMMITGUARD_REVIEWER_JIRA_EMAIL` / `_TOKEN` | none | Reviewer only (Data Center: just `_TOKEN`) |
| `COMMITGUARD_APPROVAL_SIGNERS` | none | An ssh `allowed_signers` file; when set, every decision must be signed |
| `COMMITGUARD_TOUCH_KEYS` | none | Fingerprints (`SHA256:...`, comma-separated) of signing keys you declare need a person for every signature; lets one account approve its own agent's proposals ([details](#one-account-for-the-agent-and-you)) |
| `COMMITGUARD_PASSKEYS` | none | review-server: the allowed-passkeys file; turns on the passkey review page (needs the `passkeys` extra) |
| `REVIEW_RP_ID`, `REVIEW_ORIGIN` | none | Required with passkeys: the page's host name and its exact origin (`https://`, or `http://localhost`) |
| `COMMITGUARD_COMMENT_TRIGGERS` | none | Extra bot triggers to refuse in comments, comma-separated |
| `COMMITGUARD_RELEASE_NONPROD_ENVS` | none | Environments that are not production (every other one is; names containing `prod` always are) |
| `COMMITGUARD_RELEASE_REQUIRED_CHECKS` | none | Checks every release needs green (`APP_SLUG/NAME` or `NAME`), comma-separated |
| `COMMITGUARD_RELEASE_AUTO_APPROVE` | none | Non-production environments approved by policy after every check; a production one is an error |
| `COMMITGUARD_GITHUB_APP_ID`, `COMMITGUARD_GITHUB_APP_KEY_FILE` | none | review-server: the GitHub App that answers deployment protection rules and reads checks |
| `COMMITGUARD_GITHUB_WEBHOOK_SECRET` (or `_FILE`) | none | review-server: turns on `/github/webhook`; at least 20 characters |
| `COMMITGUARD_PIPELINE_KEYS` | none | review-server: `name=<sha256 of key>,...` for pipelines' `/releases` calls |
| `COMMITGUARD_PIPELINE_KEY` | none | In the workflow: the key `commitguard release wait` sends |
| `COMMITGUARD_TRANSPORT` | `stdio` | `stdio` or `streamable-http` |
| `HOST`, `PORT` | `127.0.0.1`, `8080` | HTTP listen address. Any other address needs agent keys, or `COMMITGUARD_ALLOW_UNAUTHENTICATED=1` when something in front authenticates every request |
| `COMMITGUARD_ALLOWED_HOSTS` | `localhost,localhost:*,127.0.0.1,127.0.0.1:*` | HTTP Host headers answered (DNS-rebinding protection). Setting it replaces the default; include ports, or use `name:*` |
| `REVIEW_HOST`, `REVIEW_PORT`, `REVIEW_ALLOWED_HOSTS` | `127.0.0.1`, `8090`, as above | The review-server's listen address and accepted Host headers |
| `COMMITGUARD_RUNLOG` | `runs/runlog.jsonl` | Run log path, or `-` for JSON lines on stderr |
| `COMMITGUARD_METRICS` | `1` | HTTP: `0` turns off `/metrics` |
| `COMMITGUARD_SEED_DEMO` | `0` | `1` seeds demo issues into an empty database |

## Known limits

- CommitGuard guards its own path only (see [When the guarantees hold](#when-the-guarantees-hold)).
- Leak-guard memory lasts 24 hours per agent; content the agent read longer ago, or elsewhere, isn't tracked. It holds by source, not by meaning: a paraphrase of private content is held only if the agent read the source through CommitGuard.
- A comment can still steer an AI workflow that reads every comment. Screening stops commands, not persuasion.
- `/healthz`, `/readyz` and `/metrics` answer without an agent key; set `COMMITGUARD_METRICS=0` on exposed hosts.
- Neither GitHub nor Jira has conditional issue updates: an edit landing between approval's re-check and its write isn't detected.
- The leak guard sees only what the agent read through CommitGuard, not files, chat tools or other servers. It treats a Jira project (plus security level) as one audience and errs towards holding.
- A comment can still trigger automation CommitGuard doesn't know about. Review bots and Jira Automation rules that act on comment text, and add their triggers to `COMMITGUARD_COMMENT_TRIGGERS`.
- The queue is SQLite: fine for one broker, not for multi-instance hosting. Postgres is planned.
- Passkeys: run one review-server process (challenges and sessions live in its memory); synced passkeys have no sign counter to check; a passkey created by software can claim user verification, so enrollment is only as safe as write access to the credentials folder ([details](docs/PASSKEYS.md)). The container image doesn't include the passkeys extra yet.
- GitHub Enterprise Server, GHE.com and Jira Data Center are tested against fakes, not live servers (see [Supported trackers](#supported-trackers)). Agent comments on GitHub Enterprise Server and GHE.com assume they render Markdown as github.com does (the code block CommitGuard relies on is GitHub Flavored Markdown on all of them).
- One server talks to one GitHub host and one Jira site. Jira Cloud account ids are the same on every Atlassian site, so for Jira Cloud the check that a reviewer is set up for the proposal's tracker can't tell two Cloud sites apart; point the agent and the reviewer at the same `COMMITGUARD_JIRA_URL`.
- On GitHub Enterprise Server, reading a "public" repository and then commenting in a private one on the same server is held, although everyone who can read the private repository can read the public one: the leak guard errs towards holding.
- Release gate: the workflow step only gates workflows that run it; digests are compared as the deploy reports them, not read from the registry; GitHub's custom protection rules are a public preview and need GitHub Enterprise for private repositories; tested against fakes, not live GitHub ([details](docs/RELEASES.md#what-isnt)).
- Not yet: creating issues, labels and milestones beyond the conventions above, GitHub Projects fields, Jira custom fields.

## More

- [docs/BROKER.md](docs/BROKER.md): the secure deployment for coding agents, step by step
- [docs/PASSKEYS.md](docs/PASSKEYS.md): approving from a phone or browser with a passkey
- [docs/RELEASES.md](docs/RELEASES.md): the release gate, both GitHub Actions paths, guarantees and limits
- [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md): what is protected, from whom, and what isn't
- [docs/ENGINEERING.md](docs/ENGINEERING.md): CI gates, fuzzing, evals, supply chain, monitoring
- [SECURITY.md](SECURITY.md): reporting a vulnerability and past reviews

## Contributing

Issues and pull requests are welcome: start with [CONTRIBUTING.md](CONTRIBUTING.md). `make install && make check` runs locally what CI runs. A new tracker adapter needs an agent-side class with only `search`, `get` and `comment`, a reviewer-side class in `review.py`, and tests that its HTTP allowlist blocks writes and redirects.

## License

MIT
