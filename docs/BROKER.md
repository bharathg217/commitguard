# Broker deployment: CommitGuard for coding agents

Coding agents (Claude Code, Cursor, Copilot agent mode, Cline and others) can run shell commands. If CommitGuard runs as a local process with the tracker token in its config, the agent can read that token and go around CommitGuard. In a broker deployment:

- the **MCP server** holds the agent's tracker token, and each agent gets only a **CommitGuard key**, which can't write to GitHub or Jira;
- a separate **review-server** holds the reviewer's tracker token and applies a decision only when it carries **your signature**;
- your signing key needs **your fingerprint for every signature**, so no process can approve for you.

```
 agent (shell, editor)                 broker (where the agent can't read files or run docker)
 ─────────────────────                 ────────────────────────────────────────────────────────
 MCP client ── key ──────────────────► commitguard-server  ── agent token ──► GitHub / Jira
                                             │  shared database (queue, leak memory, audit)
 you: commitguard approve ── signature ──► commitguard review-server ── reviewer token ──► GitHub / Jira
        (Touch ID per decision)
```

## 1. Choose where the broker runs

What matters is that the agent can't read the broker's files or environment, and can't run `docker exec` into it.

| Option | Cost | Isolation |
|---|---|---|
| **Agent in a dev container**, broker on your machine | Free | The agent sees only the project folder; no Docker socket, no home folder. Recommended on a laptop. |
| **Broker as a separate OS user** (a launchd or systemd service) | Free | Works if the agent runs as you and can't read that user's files. Don't give your user access to the broker's Docker. |
| **Broker on another machine** (a server, a VM, a team host) | Hosting cost, if any | Strongest separation; needed for a team. |

If the agent runs as you, on the same machine, with Docker access, a broker on that machine does not isolate the tokens. Pick another option.

## 2. Make a signing key that needs you

On a Mac, [Secretive](https://github.com/maxgoedjen/secretive) (free, open source) keeps an SSH key in the Secure Enclave. Create a key with **Requires Authentication** turned on (it can't be changed later), and turn off any option that keeps approvals unlocked for a period. Every signature then asks for Touch ID or an Apple Watch. A FIDO2 security key (`ssh-keygen -t ed25519-sk -O verify-required`) works the same way on any OS.

Put the public key in an `allowed_signers` file for the broker:

```
bharath ecdsa-sha2-nistp256 AAAA...your-public-key...
```

## 3. Run the broker

```bash
# Agent-facing server: holds the AGENT tracker token
export COMMITGUARD_DB=/srv/commitguard/commitguard.db
export COMMITGUARD_BACKEND=github,jira          # with the GitHub and Jira variables from the README
export COMMITGUARD_TRANSPORT=streamable-http HOST=127.0.0.1 PORT=8080
export COMMITGUARD_AGENT_KEYS="claude-code=<hash>,ci-bot=<hash>"   # from: commitguard new-agent-key <name>
commitguard-server

# Reviewer process: holds the REVIEWER tracker token, accepts only signed decisions
export COMMITGUARD_APPROVAL_SIGNERS=/srv/commitguard/allowed_signers
export COMMITGUARD_REVIEWER_GITHUB_TOKEN=...    # and/or COMMITGUARD_REVIEWER_JIRA_EMAIL / _TOKEN
REVIEW_HOST=127.0.0.1 commitguard --db /srv/commitguard/commitguard.db review-server --port 8090
```

Use separate tracker accounts for the agent and the reviewer: approval is refused when both tokens belong to the same account. Expose either port beyond the machine only over HTTPS.

## 4. Connect the agent

Give the agent's MCP client the server URL and its key (see [CLIENTS.md](CLIENTS.md#4-a-shared-server-over-http)), for example:

```bash
claude mcp add --transport http commitguard http://127.0.0.1:8080/mcp --header "Authorization: Bearer <key>"
```

From a dev container, use the host's address instead of 127.0.0.1, and add it to `COMMITGUARD_ALLOWED_HOSTS`.

## 5. Review

```bash
commitguard review  --remote http://127.0.0.1:8090 --sign-with ~/path/to/key.pub   # Touch ID: shows full text
commitguard approve p_123 --remote http://127.0.0.1:8090 --sign-with ~/path/to/key.pub
commitguard reject  p_456 --remote http://127.0.0.1:8090 --sign-with ~/path/to/key.pub --reason "not done"
```

Without a signature the review-server shows only ids, issues, agents, field names, states and digests: held comment text and new titles stay hidden, and decisions are refused. Each signature covers one decision on one proposal exactly as stored; it can't be reused for another proposal, for the other decision, or after the proposal changes.

Approving from GitHub or Jira itself (reply on the issue, verified by a workflow holding the reviewer token) is on the roadmap. It will use the same signatures, because a plain comment can be posted by anything holding your GitHub login.
