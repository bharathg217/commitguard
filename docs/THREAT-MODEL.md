# Threat model

## What CommitGuard protects

- **Commitments on issues:** owner, due date, status and title on GitHub Issues (github.com, GHE.com, GitHub Enterprise Server) and Jira (Cloud and Data Center).
- **Private tracker content:** issues and comments in private repositories, Jira projects, Jira security levels and restricted comments, against being posted somewhere more public by an agent.
- **People and automation watching the tracker:** against being pinged or triggered by agent comments (mentions, slash and dot commands, known bot triggers).

## Who the attacker is

1. **Untrusted text the agent reads:** issue bodies, comments, titles and search results written by anyone who can open an issue. The main threat: prompt injection that steers the agent.
2. **The agent itself, when steered or faulty:** it can call any CommitGuard tool with any arguments, as often as it likes.
3. **On a developer machine, anything running as the developer:** an agent with a shell can read files, environment variables and credentials the developer can.

Out of scope: a compromised GitHub or Atlassian (or a compromised GitHub Enterprise Server or Jira Data Center, and whoever administers it), a compromised broker host, a malicious reviewer, and attackers with write access to CommitGuard's own code or configuration.

## Boundaries and what enforces them

| Boundary | Enforced by | Holds when |
|---|---|---|
| The agent can't change commitments | No such tool; the agent client has no write method; the HTTP client allows only reads and comment posts; the reviewer code isn't loaded by the server (tested) | CommitGuard is the agent's only route to the tracker |
| The agent can't use the tracker token or change CommitGuard's state | Broker deployment: tokens, database and `allowed_signers` live where the agent can't read or write them; agents hold only CommitGuard keys | The broker is isolated from the agent ([BROKER.md](BROKER.md)) |
| Only a person approves | Separate reviewer process and account; approval refused when the reviewer's account is the agent's (unless signed, below), or when the agent's account is unknown; optional signatures, single-use per attempt, from keys that need a confirmed prompt per use; FIDO2 signatures without the user-presence flag refused; or optional passkey confirmations with user verification required, bound to the proposal's digest, single-use, sign counters enforced where non-zero | Signing key requires user presence and is used only for CommitGuard; the agent can't reach the signing socket; reviewer token out of the agent's reach. Passkeys: every enrolled passkey was created by a person, and the agent can't write the allowed-passkeys file or its enrollment folder |
| One account approves its own agent's change only with a person | Allowed only for a signed decision whose FIDO2 signature has the user-presence flag set (proof carried in the signature), or whose key fingerprint is in `COMMITGUARD_TOUCH_KEYS` (the operator's declaration). Plain key files refused, and so is a passkey confirmation on its own (a software passkey can report user verification with no one present). Audited with the reason and key fingerprint | Broker deployment: the agent can't read the shared account's tokens, `allowed_signers` or `COMMITGUARD_TOUCH_KEYS`. A declared key really needs a person per signature |
| A batch approves only what was signed | The signed message lists every proposal id with its digest; each proposal is then claimed on that digest and nonce and passes every single-approval check. Leak-flagged proposals refused in a batch; refused proposals get a new nonce; a replayed batch with nothing left to approve changes nothing (no nonces, no audit entry); at most 50 per batch. SSH signatures only: a review-server without `allowed_signers` refuses batches | As for single decisions |
| Approval matches what was reviewed | Before-values plus a fingerprint of the raw issue state; a digest of the whole proposal under each signature | Up to the re-check-to-write window: neither tracker has conditional issue updates |
| Approval lands on the tracker the proposal was filed on | Account names carry the host for GitHub Enterprise Server and GHE.com (`github@HOST#login`) and the site for Jira Data Center (`jira@SITE#key`); approval is refused when the reviewer's accounts are on a different host or site from the agent's for that kind of issue | For Jira Cloud, account ids are the same on every Atlassian site, so two Cloud sites can't be told apart: configure one `COMMITGUARD_JIRA_URL` for both sides |
| Tokens go only to the configured tracker | `COMMITGUARD_GITHUB_API_URL` accepts only `https://api.github.com`, `https://api.SUBDOMAIN.ghe.com` and `https://HOST[:PORT]/api/v3`; Jira Data Center URLs only https with a DNS host and an optional context path. Credentials, queries, fragments, escapes, IP literals and other paths are refused at start-up; redirects are never followed | The operator sets the right host |
| Private content stays put | Leak guard: per-agent memory (24 h, in the database) of private places read; comments to more public places held; titles after private reads need a signed-off acknowledgement; held text is never echoed back to the agent. Audiences name the host or site (`github:github.com/acme/app`, `github:ghes.corp/acme/app`, `jira:jira.corp/jira/ENG`), and a "public" repository on GitHub Enterprise Server or GHE.com is the whole instance's audience, never public | Content was read through CommitGuard, within the last 24 hours |
| Comments don't act or carry data out | GitHub: agent text posted inside a code block it can't close (tested with GitHub's parser, cmark-gfm; backtick runs of 64 or more refused), so nothing in it renders or loads; Jira Cloud: an ADF code block; Jira Data Center: a `{noformat}` block, with `{noformat` (any case or spacing) and `[~` mentions refused, because Jira has parsed mentions inside `{noformat}` (JRASERVER-28146). Command lines, known triggers and invisible characters refused for bots reading raw text. After a private read, comments with web addresses, `//` links, `mailto:`, `data:` or email addresses are held | The automation's trigger is a known pattern, or added to `COMMITGUARD_COMMENT_TRIGGERS` |
| The queue stays usable | Caps per agent per issue, per agent and per issue; 7-day expiry; claims released on failure | n/a |

## Known gaps

- **Other paths:** another MCP server, the `gh` CLI, a browser session or a token the agent holds itself all bypass CommitGuard.
- **Laundering:** the leak guard doesn't see what the agent learned elsewhere (files, chat, other tools), and can't judge whether a paraphrase carries private meaning. It holds by source, not by content.
- **Reviewer judgement:** the rationale and evidence are written by the agent and can be persuasive. Reviewers should read the diff and before-values first.
- **Race window:** a human edit landing between approval's re-check and its write isn't detected.
- **Audit integrity:** the audit log lives in the broker's database; protect the broker host.
- **Key policy is verified only for FIDO2 keys:** a FIDO2 signature shows whether the key was touched (checked), and whether a PIN or fingerprint was checked too (recorded in the audit, not required). Any other SSH signature proves which key signed, not that the key required Touch ID or a PIN. The operator chooses keys that do; `allowed_signers` should list only those, and `COMMITGUARD_TOUCH_KEYS` is a declaration CommitGuard can't check.
- **A touch isn't intent:** user presence proves someone touched the key, not that they read the proposal. A process that can reach your security key or signing agent can ask for a signature at a moment you expect one.
- **The signing prompt:** it doesn't show which proposal is being signed, or how many: one batch signature can approve up to 50 proposals. A process that can reach the signing agent can ask for a signature at a moment you expect one. Use the key only for CommitGuard and confirm only prompts you started.
- **One account:** when the agent and the reviewer share a tracker account, the agent's token can do anything the reviewer can. Same-account approval is safe only when the agent can't read that token (a broker); CommitGuard can't detect where the agent runs.
- **A batch's lifetime:** the 15-minute limit applies when the batch is presented; proposals in a long batch may be applied a little later than that.
- **Software passkeys:** a passkey created by software can report user verification with no one present. Enrollment needs a one-time code shown only on a terminal, which is a speed bump, not a boundary: anything that can write the allowed-passkeys file or its `.enroll` folder, or give itself a pseudo-terminal as a user who can, can enroll its own passkey. `human_verified` means the authenticator reported verification, nothing more ([PASSKEYS.md](PASSKEYS.md)). For this reason a passkey confirmation never allows same-account approval on its own.
- **An agent driving the reviewer's browser** can open the review page and start a decision; the passkey prompt names the site, not the proposal.
- **Revoking:** deleting a line from `allowed_signers` or `allowed_passkeys` stops new decisions and ends that passkey's sign-in session; it doesn't undo decisions already made.
- **Passkey state is per process:** challenges, used-challenge records and sessions live in the review-server's memory; a restart fails closed. Synced passkeys report a sign counter of 0, so cloning isn't detectable for them.
- **Bare domains:** a bare domain name in agent text ("example.com/x") isn't detected by the link hold. It renders as inert code on GitHub, but notification emails carry the raw text and some mail clients turn bare domains into links.
- **Small free-text fields:** an owner value is a short username, not checked by the leak guard; GitHub drops assignees who aren't collaborators.
- **Unauthenticated health endpoints:** `/healthz`, `/readyz` and `/metrics` answer without a key; metrics show call counts by outcome.

- **Self-hosted trackers untested live:** GitHub Enterprise Server, GHE.com and Jira Data Center support is tested against fakes built from the vendors' API documentation, not against live servers. The inert-comment guarantees there rest on those products rendering a Markdown code block and a wiki `{noformat}` block as their documentation says.
- **Jira Service Management Data Center:** internal comments can't be told from public ones in the comment list, so reading any comment on a service-management project (or one whose type Jira doesn't report) counts as reading a restricted comment, and comments there count as visible to customers.

## How it's tested

Every attack found in reviews becomes a permanent regression test (`tests/test_redteam_*.py`, by review round), alongside property-based fuzzing of every validator and random sequences of agent calls. See [ENGINEERING.md](ENGINEERING.md).
