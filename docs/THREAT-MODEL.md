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
| The agent can't use the tracker token directly | Broker deployment: the token lives where the agent can't read it; agents hold only CommitGuard keys | The broker is isolated from the agent ([BROKER.md](BROKER.md)) |
| Only a person approves | Separate reviewer process and account; approval refused when the reviewer's account is the agent's; optional signatures from keys that need a fingerprint per use | Signing key requires user presence; reviewer token out of the agent's reach |
| Approval matches what was reviewed | Before-values plus a fingerprint of the raw issue state; a digest of the whole proposal under each signature | Up to the re-check-to-write window: neither tracker has conditional issue updates |
| Private content stays put | Leak guard: per-agent memory (24 h, in the database) of private places read; comments to more public places held; titles after private reads flagged | Content was read through CommitGuard |
| Comments don't act | Refusal of command lines, known triggers and hidden or look-alike characters; mentions defused with a zero-width space | The automation's trigger is a known pattern, or added to `COMMITGUARD_COMMENT_TRIGGERS` |
| The queue stays usable | Caps per agent per issue, per agent and per issue; 7-day expiry; claims released on failure | n/a |

## Known gaps

- **Other paths:** another MCP server, the `gh` CLI, a browser session or a token the agent holds itself all bypass CommitGuard.
- **Laundering:** the leak guard doesn't see what the agent learned elsewhere (files, chat, other tools), and can't judge whether a paraphrase carries private meaning. It holds by source, not by content.
- **Reviewer judgement:** the rationale and evidence are written by the agent and can be persuasive. Reviewers should read the diff and before-values first.
- **Race window:** a human edit landing between approval's re-check and its write isn't detected.
- **Audit integrity:** the audit log lives in the broker's database; protect the broker host.

## How it's tested

Every attack found in reviews becomes a permanent regression test (`tests/test_redteam_*.py`), alongside property-based fuzzing of every validator and random sequences of agent calls. A scheduled red-team run tries new attacks every day. See [ENGINEERING.md](ENGINEERING.md).
