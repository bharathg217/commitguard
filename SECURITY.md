# Security

## What CommitGuard guarantees

An agent connected to CommitGuard cannot set an issue's owner, due date, status or title, regardless of its input. Proposals only take effect when a reviewer approves them with the review CLI, and only if the issue hasn't changed since the proposal was filed.

With the GitHub backend, the agent can only read and comment on the repositories in `COMMITGUARD_GITHUB_REPOS`. Requests to any other path are refused before they are sent, redirects are never followed, and search results from other repositories are dropped. The same holds on GitHub Enterprise Server and GHE.com (`COMMITGUARD_GITHUB_API_URL`), and for the Jira projects in `COMMITGUARD_JIRA_PROJECTS` on Jira Cloud and Jira Data Center.

## What it doesn't guarantee

- It doesn't stop an agent from writing a misleading or poorly judged **comment**. Comments are capped at 4,000 characters, attributed to the agent, can't contain slash-command lines, and post @mentions without notifying anyone. The quality evals check tone and accuracy.
- With the GitHub backend, the agent token technically has Issues write permission, because GitHub has no comment-only scope. The agent-side HTTP allowlist is what blocks other writes. Keep the agent token on the server only, scope it to the repositories you allowlist, and rotate it regularly.
- The reviewer token must never be given to the server or the agent.
- With the demo SQLite backend, the reviewer name is whatever the person at the CLI types; only the GitHub backend verifies reviewer identity.

## Security review history

- **v0.2.0**: an independent red-team review of v0.1.0 confirmed the core guarantee held and found 11 issues. Severity: 3 high (search scope widening, redirects bypassing the allowlist, non-atomic GitHub approval), 5 medium, 3 low. All were fixed in v0.2.0 except per-session run ids under the HTTP transport, which is documented as a known limit. Every confirmed attack is a regression test in `tests/test_redteam_regressions.py`.

- **v0.3.0**: an HTTP load test found that concurrent calls shared one SQLite connection across threads, which returned wrong "not found" answers and could have let two concurrent proposals race past the per-issue cap. Calls are now serialized per server process; `test_concurrent_tool_calls_are_correct` fails without the fix. The release also adds Host-header checks on the HTTP endpoint, a 256 KB request body cap, an https-only GitHub API base, and property-based fuzzing of every agent input.

## Supported versions

Security fixes go into the latest minor release. Upgrade with `pip install -U commitguard-mcp`.

| Version | Supported |
|---|---|
| 0.3.x | Yes |
| < 0.3 | No |

## Verifying what you install

Releases are built only by `.github/workflows/release.yml` from a tagged commit, after the full CI gate. PyPI files carry PyPI attestations; from v0.3.0, wheels also carry GitHub build provenance, and container images are signed with cosign (keyless) and attested. See [docs/RELEASE.md](docs/RELEASE.md#verify-a-release-anyone-can-do-this).

## Reporting a vulnerability

If you find a way for an agent to change a commitment field, read a repository outside the allowlist, or approve its own proposal, please open a private security advisory on the repository rather than a public issue. Include the steps to reproduce. A reproducible bypass will be fixed and added to the regression suite.
