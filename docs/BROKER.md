# Broker deployment: CommitGuard for coding agents

Coding agents (Claude Code, Cursor, Copilot agent mode, Cline and others) can run shell commands. If CommitGuard runs as a local process with the tracker token in its config, the agent can read that token and go around CommitGuard. In a broker deployment:

- the **MCP server** holds the agent's tracker token, and each agent gets only a **CommitGuard key**, which can read and comment but can't change issue fields;
- a separate **review-server** holds the reviewer's tracker token and applies a decision only when it carries **your signature**;
- your signing key needs you to **confirm a Touch ID, PIN or security-key prompt for every signature**, so nothing can approve without that confirmation.

```
 agent (shell, editor)                 broker (where the agent can't read files or run docker)
 ─────────────────────                 ────────────────────────────────────────────────────────
 MCP client ── key ──────────────────► commitguard-server  ── agent token ──► GitHub / Jira
                                             │  shared database (queue, leak memory, audit)
 you: commitguard approve ── signature ──► commitguard review-server ── reviewer token ──► GitHub / Jira
        (a touch, Touch ID or PIN per decision)
```

## 1. Choose where the broker runs

What matters is that the agent can't read the broker's files or environment, and can't run `docker exec` into it.

| Option | Cost | Isolation |
|---|---|---|
| **Agent in a dev container**, broker on your machine | Free | The agent sees only the project folder: no Docker socket, no home folder. Turn off Git credential sharing and SSH-agent forwarding for that container (VS Code Dev Containers share both by default), or the agent gets a GitHub login and your signing socket. Recommended on a laptop. |
| **Broker as a separate OS user** (a launchd or systemd service) | Free | Keeps the tokens and database away from an agent running as you. Weaker for signing: an agent running as you can reach your signing agent and trigger prompts, so confirm only prompts you started. Don't give your user access to the broker's Docker. |
| **Broker on another machine** (a server, a VM, a team host) | Hosting cost, if any | Strongest separation; needed for a team. |

If the agent runs as you, on the same machine, with Docker access, a broker on that machine does not isolate the tokens. Pick another option.

## 2. Make a signing key that needs you

**On any OS (Windows, Linux, macOS): a FIDO2 security key** such as a YubiKey. Make the key with `ssh-keygen -t ed25519-sk -O verify-required` (or `-t ecdsa-sk` for keys that don't support ed25519): each signature needs a touch, and your PIN (or fingerprint, on a biometric key). This is the strongest option, because the signature itself records the touch: CommitGuard reads the key's user-presence flag and refuses a signature made without one (for example from a key made with `-O no-touch-required`). It needs an OpenSSH build with security-key support; if `ssh-keygen -t ed25519-sk` fails with an error about security keys or `SecurityKeyProvider` (the OpenSSH bundled with macOS has shipped without it), install OpenSSH from your package manager, for example Homebrew on a Mac.

**On a Mac, without a security key:** [Secretive](https://github.com/maxgoedjen/secretive) (free, open source) keeps an SSH key in the Secure Enclave. Create a key with the strictest authentication level it offers (biometric only, if available; the level can't be changed later), and turn off any option that keeps approvals unlocked for a period. Point `SSH_AUTH_SOCK` at Secretive's socket when you sign. Every signature then needs a Touch ID (or, at lower levels, Apple Watch or your login password) confirmation. Its signatures are ordinary ECDSA signatures: nothing in them shows that you were asked.

Use this key only for CommitGuard. The prompt shows which program asked, not which proposal is being signed, so confirm only prompts you started yourself.

Put the public key in an `allowed_signers` file for the broker:

```
bharath ecdsa-sha2-nistp256 AAAA...your-public-key...
```

## 3. Run the broker

```bash
# Agent-facing server: holds the AGENT tracker token
export COMMITGUARD_DB=/srv/commitguard/commitguard.db
export COMMITGUARD_BACKEND=github,jira          # with the GitHub and Jira variables from the README
# GitHub Enterprise Server / GHE.com: COMMITGUARD_GITHUB_API_URL; Jira Data Center: COMMITGUARD_JIRA_FLAVOR=datacenter.
# Set them the same for both processes below: approval is refused if the reviewer points at another host or site.
export COMMITGUARD_TRANSPORT=streamable-http HOST=127.0.0.1 PORT=8080
export COMMITGUARD_AGENT_KEYS="claude-code=<hash>,ci-bot=<hash>"   # from: commitguard new-agent-key <name>
commitguard-server

# Reviewer process: holds the REVIEWER tracker token, accepts only signed decisions
export COMMITGUARD_APPROVAL_SIGNERS=/srv/commitguard/allowed_signers
export COMMITGUARD_REVIEWER_GITHUB_TOKEN=...    # and/or COMMITGUARD_REVIEWER_JIRA_EMAIL / _TOKEN (Data Center: _TOKEN only, a PAT)
REVIEW_HOST=127.0.0.1 commitguard --db /srv/commitguard/commitguard.db review-server --port 8090
```

Use separate tracker accounts for the agent and the reviewer where you can: approval is refused when both tokens belong to the same account, unless the decision's signature shows a person acted. Expose either port beyond the machine only over HTTPS.

**One account for both (solo developers).** If you have only one GitHub or Jira account, you can give the broker that account's token twice (agent and reviewer). Approval by it is then allowed only for signatures that show a person acted:

- a FIDO2 security key's signature with its touch flag set: proof, nothing to configure;
- a key you declare needs Touch ID, a PIN or similar for every signature (a Secretive key, say): add its fingerprint to the review-server's environment. This is a declaration CommitGuard can't check, so list only keys made that way:

  ```bash
  ssh-keygen -lf ~/path/to/key.pub          # prints: 256 SHA256:abc... comment (ECDSA)
  export COMMITGUARD_TOUCH_KEYS=SHA256:abc...   # comma-separated for several keys
  ```

A signature from a plain key file is refused for the same account, because an agent on your machine could use the file too, and so is a [passkey](PASSKEYS.md) confirmation: a passkey created by software can report user verification with no one present. We chose a comma-separated list of fingerprints in an environment variable over a file of keys: fingerprints are short and are what `ssh-keygen -l` prints on every OS; the setting sits next to `COMMITGUARD_APPROVAL_SIGNERS` in the broker's environment, with no second file to protect and keep in sync; and accepting either a path or a list would make a value ambiguous. The `allowed_signers` file itself can't carry the mark: ssh-keygen refuses options it doesn't know.

With one account, the agent's token can do anything you can on the tracker, so keep it in the broker where the agent can't read it.

## 4. Connect the agent

Give the agent's MCP client the server URL and its key (see [CLIENTS.md](CLIENTS.md#4-a-shared-server-over-http)), for example:

```bash
claude mcp add --transport http commitguard http://127.0.0.1:8080/mcp --header "Authorization: Bearer <key>"
```

From a dev container, the broker must listen where the container can reach it: on Docker Desktop, `host.docker.internal`; on Linux Docker Engine, bind the broker to the Docker bridge address (often 172.17.0.1) rather than 127.0.0.1. Then set `COMMITGUARD_ALLOWED_HOSTS=localhost:*,127.0.0.1:*,host.docker.internal:*` (add `172.17.0.1:*`, or whatever address you bound, on Linux) (setting it replaces the default, and entries need a port or `:*`).

## 5. Review

```bash
commitguard review  --remote http://127.0.0.1:8090 --sign-with ~/path/to/key.pub   # Touch ID: shows full text
commitguard approve p_123 --remote http://127.0.0.1:8090 --sign-with ~/path/to/key.pub
commitguard reject  p_456 --remote http://127.0.0.1:8090 --sign-with ~/path/to/key.pub --reason "not done"
commitguard approve --batch p_123 p_124 p_125 --remote http://127.0.0.1:8090 --sign-with ~/path/to/key.pub
```

A batch is one signature (one touch) over up to 50 proposals: the signed message lists each proposal's id and digest (`commitguard-batch:v1:approve:<time>:<count>:<id>=<digest>,...`, sorted by id), so it can't be moved to a different set or a changed proposal. The review-server checks it once, then applies each proposal with every check a single approval has. Proposals with a leak flag are refused in a batch; approve each of them on its own. One refusal doesn't stop the others, the answer lists each proposal's result, and every proposal not approved gets a new nonce, so the same signature can't approve it later. Presenting the batch again once nothing in it can be approved changes nothing: no new nonces and no audit entry, so a captured batch request can't be replayed to make your fresh decisions fail. The CLI refuses before signing if an id isn't pending or carries a leak flag, and exits non-zero if any proposal was refused. The endpoint is `POST /decisions/batch` with `{"items": [{"proposal_id", "digest"}, ...], "signature"}`.

Without a signature the review-server shows only ids, issues, agents, field names, states, expiry times, digests and whether a leak sign-off is needed: held comment text and new titles stay hidden, and decisions are refused. Each signature covers one decision, including any leak sign-off, on one proposal exactly as stored (or, for a batch, a listed set of proposals exactly as stored). It expires after 15 minutes, and can't be reused for another proposal or the other decision, after the proposal changes, or after any failed attempt. A signed listing request is valid for 5 minutes, and anyone who captures it can reuse it within that time. Every signature is first checked mathematically inside CommitGuard (microseconds); only a genuine signature from a key in `allowed_signers` reaches the slower ssh-keygen check, so a flood of forged or unsigned requests can't delay a real one. This holds for the key types below; a signature from a listed key of any other type (DSA, say) goes straight to ssh-keygen, so list only supported types. Supported key types: ed25519, ECDSA and RSA, plus their FIDO (`-sk`) versions. Certificates (`cert-authority` lines) aren't supported.

To approve from a phone or any browser instead, with Face ID, a fingerprint, Windows Hello or a security key, turn on passkeys on the review-server: [PASSKEYS.md](PASSKEYS.md). It uses the same proposal digest and the same approval checks, and the broker's terminal is where passkeys are enrolled.

Approving from GitHub or Jira itself (reply on the issue, verified by a workflow holding the reviewer token) is on the roadmap. It will use the same signatures, because a plain comment can be posted by anything holding your GitHub login.
