# Contributing to CommitGuard

Thanks for helping. CommitGuard exists for one guarantee: an agent can read, comment and propose, but can never write a commitment (owner, due date, status, title). Every change has to keep that true.

## Set up

```bash
make install   # .venv with dev tools (Python 3.11 or newer)
make check     # what CI runs without Docker: lint, types, tests, fuzzing, evals, benchmarks
make help      # everything else, including the demos and `make docker-smoke`
```

## Seven rules every change keeps

1. **No write tools.** The server exposes only `search_issues`, `get_issue`, `add_comment`, `propose_update` and `list_my_proposals`.
2. **No write methods on the agent side.** `AgentClient` and the agent-side trackers have no method that sets owner, due date, status or title.
3. **The server never loads `review.py`.** Applying changes lives in a separate process; a test checks the import graph.
4. **The HTTP allowlist stays closed.** Agent-side HTTP allows only reading issues, comments and search, and posting comments. Redirects are never followed.
5. **Approvals stay human and fresh.** An agent identity can't be the reviewer, and a proposal is refused if the issue changed since it was filed.
6. **Every fixed attack becomes a regression test** in `tests/test_redteam_regressions.py`.
7. **The supply chain stays pinned.** Actions by commit SHA, dependencies hash-locked (`make lock`), and the safety eval at 100%.

## Adding a tracker adapter (Linear, Jira, ...)

- An agent-side class with only `search`, `get` and `comment` (see `AgentTracker` in `src/commitguard/trackers.py`).
- A reviewer-side class in `src/commitguard/review.py`, which is the only place that writes commitment fields.
- Tests that its HTTP allowlist blocks every write and every redirect.

## Pull requests

- Keep each pull request to one change, with a test that fails without it.
- `make check` passes locally; CI runs the same plus Windows, the MCP client tests and the container checks.
- Security problems: please don't open a public issue. Use [private vulnerability reporting](https://github.com/bharathg217/commitguard/security/advisories/new) (see SECURITY.md).
