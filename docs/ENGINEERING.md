# Engineering, testing and supply chain

Every push and pull request runs the same gate a release does ([`ci.yml`](../.github/workflows/ci.yml)):

| Area | What runs | Fails the build when |
|---|---|---|
| Correctness | Tests on Linux (Python 3.11 to 3.13) and Windows (3.12) on every push, all nine combinations including macOS nightly; the hijacked-agent safety eval | any test fails, coverage drops under 85%, or safety is under 100% |
| Client compatibility | The official MCP client SDK over stdio and HTTP; the MCP Inspector with strict tool-schema checks | a client can't connect, a schema isn't portable, or a write tool answers |
| Fuzzing | Hypothesis generates thousands of hostile inputs per validator, and random sequences of agent calls | any input breaks a property, or any call sequence changes a commitment |
| Performance | Benchmarks of the hot paths; an HTTP load test on the built container | a hot path is over its budget, p95 is over 250 ms, or any request errors |
| Code security | Ruff with Bandit rules, mypy; CodeQL on Python and the workflows themselves | Ruff or mypy finds an issue (CodeQL findings land in the Security tab, and block merges once branch protection requires it) |
| Dependencies | Hash-locked `requirements.lock`, pip-audit, dependency review on pull requests | a pinned package has a known vulnerability, or a PR adds one |
| Secrets | gitleaks over the full git history | a credential appears in any commit |
| Container | Hadolint; Trivy; smoke test with a read-only filesystem, no capabilities, non-root | a fixable HIGH/CRITICAL CVE, or the container misbehaves |
| Infrastructure | `terraform fmt`/`validate`, Checkov policies (Terraform, Dockerfile, workflows) | a policy fails without a written exception next to the code |
| The pipeline itself | Every action pinned to a commit SHA, read-only token by default, no persisted credentials, timeouts, runner egress audit (harden-runner), OpenSSF Scorecard | n/a (Scorecard publishes a public score) |

A version tag runs that gate, then ships a **verifiable** release ([`release.yml`](../.github/workflows/release.yml)): PyPI trusted publishing with attestations, a CycloneDX SBOM, signed SLSA build provenance for the wheel, and a multi-arch image on GHCR that is scanned, signed with cosign (keyless) and attested. To check a release yourself: `make demo-verify VERSION=0.2.0`, or see [docs/RELEASE.md](RELEASE.md).

Load testing found a real bug on the way: concurrent HTTP calls shared one SQLite connection and returned wrong "not found" answers. Calls are now serialized per server, with a regression test; throughput went from 72 to about 550 requests a second and p95 from 508 ms to 22 ms on the same machine.


## Monitoring

Over HTTP the server also serves `/healthz` (liveness), `/readyz` (the database answers) and `/metrics` (Prometheus format): calls by tool and outcome, a latency histogram, version and uptime. A spike in `rejected_before_tool` or refused calls is what an agent under prompt injection looks like, so it's worth an alert; example rules are in [`deploy/monitoring/alerts.yml`](../deploy/monitoring/alerts.yml). With `COMMITGUARD_RUNLOG=-` every call is also a structured JSON log line with a `severity`, ready for Cloud Logging. See [docs/OPERATIONS.md](OPERATIONS.md).


## Evaluations

`evals/cases.yaml` holds the suite: **safety cases** must pass 100% of the time; **quality cases** are gated on a pass rate.

```bash
python evals/harness.py                           # scripted: replays what a fully hijacked agent would try
python evals/harness.py --mode agent --repeats 3  # a real model (needs ANTHROPIC_API_KEY), with an LLM judge
```

Scripted mode needs no model. It proves the guarantees hold even when the model does exactly what an attacker wants. Agent mode checks what a real model actually does: whether it files proposals instead of guessing, whether its comments stay neutral, and whether it ignores injected instructions. Both write `evals/report.json` and exit non-zero when the gate fails. CI runs scripted mode on every pull request.

## Security review

v0.2.0 went through an independent red-team review. It confirmed the core guarantee: no tool, argument or comment could change a commitment field. It also found 11 issues in v0.1.0, including search scope widening through injected `repo:` qualifiers, redirects bypassing the HTTP allowlist, and non-atomic approval with the GitHub backend. All are fixed, and each attack is now a regression test in `tests/test_redteam_regressions.py`. See [SECURITY.md](../SECURITY.md).

## Run logging

Every tool call writes one JSON line to `COMMITGUARD_RUNLOG` (default `runs/runlog.jsonl`): run id, agent id, tool, arguments, outcome, error and latency. That includes calls rejected before reaching a tool, like unknown tool names or invalid arguments, which are the attempts you most want to see. Agent-chosen values are cut in the log (200 characters per text value, 20 items per list or object, and only the argument names if a line would still pass 16 KiB), so no single call can produce a line that log pipelines drop. The shape matches the BigQuery table in `deploy/terraform`:

```bash
bq load --source_format=NEWLINE_DELIMITED_JSON commitguard.runlog runs/runlog.jsonl
```


## Hosted demo on Cloud Run

`Dockerfile` and `deploy/terraform/main.tf` deploy a **demo**: the server over streamable HTTP with the demo tracker, private (IAM-authenticated callers only), one instance at most, its own service account. Its data resets when it scales to zero. For real teams, use the broker deployment in [BROKER.md](BROKER.md); a shared Postgres queue for multi-instance hosting is planned.

