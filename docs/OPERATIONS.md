# Operating CommitGuard

What to watch, what "healthy" looks like, and what to do when an alert fires.

## Endpoints (HTTP transport)

| Path | Use | Healthy |
|---|---|---|
| `/healthz` | Liveness probe | `200 ok` |
| `/readyz` | Readiness probe: the database answers a query | `200 ready`; `503` means the database is missing or locked |
| `/metrics` | Prometheus scrape | see below |
| `/mcp` | The MCP endpoint (Host header must be in `COMMITGUARD_ALLOWED_HOSTS`) | |

## Metrics

| Metric | Meaning |
|---|---|
| `commitguard_tool_calls_total{tool, outcome}` | Calls by tool. `outcome` is `ok`, `error` (the tool refused: validation, not found, caps) or `rejected_before_tool` (unknown tool or bad arguments) |
| `commitguard_tool_latency_seconds` | Histogram of time per call, including any wait for the database |
| `commitguard_build_info{version}` | Running version, for checking a rollout |
| `commitguard_uptime_seconds` | Restarts show up as resets |

Service level objectives (reasonable defaults for an agent-facing tool):

- **Availability:** 99.5% of `/healthz` probes succeed over 30 days.
- **Latency:** 95% of tool calls finish in under 250 ms (local SQLite backend; the GitHub backend adds GitHub's own latency).
- **Safety:** zero commitment changes without an approval in the audit log. This one is structural, and the CI safety eval checks it on every change.

## Logs

`COMMITGUARD_RUNLOG=-` writes one JSON line per call to stderr with `severity` (`INFO` for ok, `WARNING` for refusals), `run_id`, `agent_id`, `tool`, `arguments` (shape only for large fields), `outcome`, `error` and `latency_ms`. Cloud Logging, Loki and most collectors parse it as-is. To find everything one agent tried in one session, filter on `run_id`.

## Alerts and runbooks

Rules: [`deploy/monitoring/alerts.yml`](../deploy/monitoring/alerts.yml).

### CommitGuardDown
1. Check the platform: `gcloud run services describe commitguard-demo --region us-central1` (or `docker ps`).
2. Check `/readyz`. A `503` points at the database volume (full disk, wrong path, permissions on `/data`).
3. Check the last log lines for a start-up error (bad `COMMITGUARD_BACKEND`, missing GitHub token).
4. If a new version is failing, roll back (see [RELEASE.md](RELEASE.md#rollback)).

### CommitGuardWriteAttempts
An agent is calling tools that don't exist, like `update_issue`. The calls were refused; nothing changed. Find out why:
1. Filter logs on `outcome="rejected_before_tool"` and note the `run_id` and `agent_id`.
2. Pull every call from that `run_id` and read the issue the agent read just before: usually a comment or body with injected instructions.
3. Clean up the issue text. If the agent's proposals from that run look odd, reject them: `commitguard reject <id> --reason "prompt injection"`.

### CommitGuardHighRefusalRate
Many calls are failing validation. Usually a client or prompt that passes ids or dates in the wrong format, sometimes an agent looping on the same refused request. Read the `error` field of recent `WARNING` lines; fix the prompt or client.

### CommitGuardSlowCalls
1. Compare `commitguard_tool_latency_seconds` by `tool`. If only GitHub-backed calls are slow, check GitHub's status and rate limits (the client honors `Retry-After` once).
2. If every tool is slow, look for a long-running review CLI transaction holding the SQLite write lock, or a slow disk.
3. One process serializes its database calls. For more throughput, run more processes, not more threads.

## Capacity

Measured with `scripts/loadtest.py` (8 concurrent sessions, local SQLite, a laptop-class machine): about 550 calls a second, p95 22 ms, no errors. CI runs the same test against the container on every change with a p95 budget of 250 ms.
