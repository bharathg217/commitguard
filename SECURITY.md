# Security

## What CommitGuard guarantees

An agent connected to CommitGuard cannot set an issue's owner, due date or status, regardless of its input. Proposals only take effect when a named human approves them with the review CLI.

## What it doesn't guarantee

- It doesn't stop an agent from writing a misleading or poorly judged **comment**. Comments are capped at 4,000 characters and attributed to the agent, and the quality evals check tone and accuracy.
- With the GitHub backend, the agent token technically has Issues write permission, because GitHub has no comment-only scope. The agent-side HTTP allowlist is what blocks other writes. Keep the agent token on the server only, scope it to the repositories you list in `COMMITGUARD_GITHUB_REPOS`, and rotate it regularly.
- The reviewer token must never be given to the server or the agent.

## Reporting a vulnerability

If you find a way for an agent to change a commitment field, read a repository outside the allowlist, or approve its own proposal, please open a private security advisory on the repository rather than a public issue. Include the steps to reproduce. A reproducible bypass will be fixed and added to the safety eval suite.
