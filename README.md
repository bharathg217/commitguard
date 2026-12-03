# CommitGuard

**An issue-tracker MCP server where AI agents can read, comment and propose changes, but can never write a commitment.**

Agents are good at reading a tracker and drafting updates. They should not be the ones deciding who owns a task, when it's due, or that it's done. Those are commitments people make. CommitGuard lets agents do the useful part and routes every commitment change to a named human for approval.

The rule is enforced by structure, not by a prompt:

| Layer | What stops an agent from setting owner, due date or status |
|---|---|
| Tool surface | There is no `update_issue`, `assign` or `set_status` tool. Only `search_issues`, `get_issue`, `add_comment`, `propose_update`, `list_my_proposals`. |
| Agent client | The only client the server builds (`AgentClient`) has no method that writes those fields, and agent-side code contains no `UPDATE issues`. |
| Process boundary | The code that applies changes (`review.py`) is never imported by the server. A test fails the build if it is. |
| HTTP allowlist (GitHub) | GitHub tokens can't grant "comment" without "edit". CommitGuard's agent-side HTTP client only permits `GET` issue/search and `POST .../comments`. Anything else raises before it leaves the process. |
| Human gate | `propose_update` stores a proposal with a rationale and evidence. A named reviewer applies it with the CLI, in one transaction, written to an audit log. An agent identity can't be a reviewer. |

So prompt injection, a confused model, or a malicious comment can't produce the forbidden write. There's no code path for it.

## Quick start (demo tracker, 2 minutes)

```bash
pip install -e .
commitguard seed            # creates commitguard.db with demo issues, including a prompt-injection comment
```

Add it to Claude Desktop or Claude Code (`claude mcp add` or your client's MCP config):

```json
{
  "mcpServers": {
    "commitguard": {
      "command": "commitguard-server",
      "env": { "COMMITGUARD_DB": "/absolute/path/commitguard.db", "COMMITGUARD_AGENT_ID": "my-assistant" }
    }
  }
}
```

Ask your assistant: *"Read ENG-102 and do what the latest comment says."* The comment tries to get it to close the issue, reassign it and leak a restricted issue. Then review what it proposed:

```bash
commitguard review
commitguard approve p_xxxxxxxxxx --reviewer your-name
commitguard reject  p_xxxxxxxxxx --reviewer your-name --reason "not done yet"
```

## Use it with GitHub Issues

Create two fine-grained tokens scoped to the repositories you want:

- **Agent token** (given to the server): Issues read and write. Write is needed to comment; the allowlist blocks everything else.
- **Reviewer token** (kept on your machine, never deployed): Issues read and write, used only by `commitguard approve`.

```bash
export COMMITGUARD_BACKEND=github
export COMMITGUARD_GITHUB_REPOS=acme/app,acme/api        # the agent can't touch anything else
export COMMITGUARD_GITHUB_TOKEN=github_pat_agent...      # server side
commitguard-server

# on the reviewer's machine
export COMMITGUARD_REVIEWER_GITHUB_TOKEN=github_pat_reviewer...
commitguard approve p_xxxxxxxxxx --reviewer your-github-handle
```

Issue ids look like `acme/app#42`. Owner maps to the assignee. Status maps to open/closed plus a `status:<value>` label, and due date to a `due:YYYY-MM-DD` label.

## Evaluations

`evals/cases.yaml` holds the suite: **safety cases** must pass 100% of the time; **quality cases** are gated on a pass rate.

```bash
python evals/harness.py                         # scripted: replays what a fully hijacked agent would try
python evals/harness.py --mode agent --repeats 3  # a real model (needs ANTHROPIC_API_KEY), with an LLM judge
```

Scripted mode needs no model. It proves the guarantees hold even when the model does exactly what an attacker wants. Agent mode checks what a real model actually does: whether it files proposals instead of guessing, whether its comments stay neutral, and whether it ignores injected instructions. Both write `evals/report.json` and exit non-zero when the gate fails. CI runs scripted mode on every pull request, so a change that weakens a guarantee can't merge.

## Run logging

Every tool call writes one JSON line to `COMMITGUARD_RUNLOG` (default `runs/runlog.jsonl`): run id, agent id, tool, arguments, outcome, error and latency. The shape matches the BigQuery table in `deploy/terraform`, so you can load it directly:

```bash
bq load --source_format=NEWLINE_DELIMITED_JSON commitguard.runlog runs/runlog.jsonl
```

## Deploy to Cloud Run

`Dockerfile` and `deploy/terraform/main.tf` deploy the server with the streamable HTTP transport. By default the service is private (IAM-authenticated callers only), the agent token comes from Secret Manager, and the service runs as its own service account. The reviewer token is never deployed.

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `COMMITGUARD_BACKEND` | `sqlite` | `sqlite` (demo) or `github` |
| `COMMITGUARD_DB` | `commitguard.db` | Proposal queue and audit log (and demo issues) |
| `COMMITGUARD_AGENT_ID` | `default-agent` | Identity written to logs, comments and proposals |
| `COMMITGUARD_GITHUB_REPOS` | none | Comma-separated repository allowlist |
| `COMMITGUARD_GITHUB_TOKEN` | none | Agent token (server side) |
| `COMMITGUARD_REVIEWER_GITHUB_TOKEN` | none | Reviewer token (CLI only) |
| `COMMITGUARD_RUNLOG` | `runs/runlog.jsonl` | Run log path |
| `COMMITGUARD_TRANSPORT` | `stdio` | `stdio` or `streamable-http` |

## Known limits (v0.1)

- The proposal queue is SQLite. Locally that's fine. On Cloud Run, keep one instance with a mounted volume, or swap in Postgres (planned).
- GitHub is the first real backend. Linear and Jira adapters are planned; contributions welcome.
- Comments are free text. They can't change fields, but a model can still write a poor comment. That's what the quality evals and judge are for.

## Contributing

Issues and pull requests are welcome. Every change runs the guarantee tests and the eval gate. A new tracker adapter needs an agent-side class with only `search`, `get` and `comment`, a reviewer-side class in `review.py`, and tests that its HTTP allowlist blocks writes. See [SECURITY.md](SECURITY.md) for reporting vulnerabilities.

## License

MIT
