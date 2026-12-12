# Threat model

## What CommitGuard protects

- **Commitments on issues:** owner, due date, status and title on GitHub Issues and Jira Cloud.
- **Private tracker content:** issues and comments in private repositories, Jira projects, Jira security levels and restricted comments, against being posted somewhere more public by an agent.
- **People and automation watching the tracker:** against being pinged or triggered by agent comments (mentions, slash and dot commands, known bot triggers).

## Who the attacker is

1. **Untrusted text the agent reads:** issue bodies, comments, titles and search results written by anyone who can open an issue. The main threat: prompt injection that steers the agent.
2. **The agent itself, when steered or faulty:** it can call any CommitGuard tool with any arguments, as often as it likes.
3. **On a developer machine, anything running as the developer:** an agent with a shell can read files, environment variables and credentials the developer can.

Out of scope: a compromised GitHub or Atlassian, a compromised broker host, a malicious reviewer, and attackers with write access to CommitGuard's own code or configuration.

## Boundaries and what enforces them

| Boundary | Enforced by | Holds when |
|---|---|---|
| The agent can't change commitments | No such tool; the agent client has no write method; the HTTP client allows only reads and comment posts; the reviewer code isn't loaded by the server (tested) | CommitGuard is the agent's only route to the tracker |
| The agent can't use the tracker token or change CommitGuard's state | Broker deployment: tokens, database and `allowed_signers` live where the agent can't read or write them; agents hold only CommitGuard keys | The broker is isolated from the agent ([BROKER.md](BROKER.md)) |
| Only a person approves | Separate reviewer process and account; approval refused when the reviewer's account is the agent's, or when the agent's account is unknown; optional signatures, single-use per attempt, from keys that need a confirmed prompt per use; or optional passkey confirmations with user verification required, bound to the proposal's digest, single-use, sign counters enforced where non-zero | Signing key requires user presence and is used only for CommitGuard; the agent can't reach the signing socket; reviewer token out of the agent's reach. Passkeys: every enrolled passkey was created by a person, and the agent can't write the allowed-passkeys file or its enrollment folder |
| Approval matches what was reviewed | Before-values plus a fingerprint of the raw issue state; a digest of the whole proposal under each signature | Up to the re-check-to-write window: neither tracker has conditional issue updates |
| Private content stays put | Leak guard: per-agent memory (24 h, in the database) of private places read; comments to more public places held; titles after private reads need a signed-off acknowledgement; held text is never echoed back to the agent | Content was read through CommitGuard, within the last 24 hours |
| Comments don't act or carry data out | GitHub: agent text posted inside a code block it can't close (tested with GitHub's parser, cmark-gfm; backtick runs of 64 or more refused), so nothing in it renders or loads; Jira: an ADF code block. Command lines, known triggers and invisible characters refused for bots reading raw text. After a private read, comments with web addresses, `//` links, `mailto:`, `data:` or email addresses are held | The automation's trigger is a known pattern, or added to `COMMITGUARD_COMMENT_TRIGGERS` |
| The queue stays usable | Caps per agent per issue, per agent and per issue; 7-day expiry; claims released on failure | n/a |

## Known gaps

- **Other paths:** another MCP server, the `gh` CLI, a browser session or a token the agent holds itself all bypass CommitGuard.
- **Laundering:** the leak guard doesn't see what the agent learned elsewhere (files, chat, other tools), and can't judge whether a paraphrase carries private meaning. It holds by source, not by content.
- **Reviewer judgement:** the rationale and evidence are written by the agent and can be persuasive. Reviewers should read the diff and before-values first.
- **Race window:** a human edit landing between approval's re-check and its write isn't detected.
- **Audit integrity:** the audit log lives in the broker's database; protect the broker host.
- **Key policy isn't verified:** an SSH signature proves which key signed, not that the key required Touch ID or a PIN. The operator chooses keys that do; `allowed_signers` should list only those.
- **The signing prompt:** it doesn't show which proposal is being signed. A process that can reach the signing agent can ask for a signature at a moment you expect one.
- **Software passkeys:** a passkey created by software can report user verification with no one present. Enrollment needs a one-time code shown only on a terminal, which is a speed bump, not a boundary: anything that can write the allowed-passkeys file or its `.enroll` folder, or give itself a pseudo-terminal as a user who can, can enroll its own passkey. `human_verified` means the authenticator reported verification, nothing more ([PASSKEYS.md](PASSKEYS.md)).
- **An agent driving the reviewer's browser** can open the review page and start a decision; the passkey prompt names the site, not the proposal.
- **Passkey state is per process:** challenges, used-challenge records and sessions live in the review-server's memory; a restart fails closed. Synced passkeys report a sign counter of 0, so cloning isn't detectable for them.
- **Bare domains:** a bare domain name in agent text ("example.com/x") isn't detected by the link hold. It renders as inert code on GitHub, but notification emails carry the raw text and some mail clients turn bare domains into links.
- **Small free-text fields:** an owner value is a short username, not checked by the leak guard; GitHub drops assignees who aren't collaborators.
- **Unauthenticated health endpoints:** `/healthz`, `/readyz` and `/metrics` answer without a key; metrics show call counts by outcome.

## How it's tested

Every attack found in reviews becomes a permanent regression test (`tests/test_redteam_*.py`, by review round), alongside property-based fuzzing of every validator and random sequences of agent calls. See [ENGINEERING.md](ENGINEERING.md).
