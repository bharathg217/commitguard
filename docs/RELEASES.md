# Release gate

One person's approval deploys a release, after every check, and the approval covers exactly what was checked: the repository, the environment, the commit, the artifact digests and the required checks. If any of those is different when the deploy asks for its approval, the deploy is refused.

This page covers how it works, the two ways to use it with GitHub Actions, what it guarantees and what it doesn't. It has been tested against a fake of the GitHub REST API built from GitHub's documentation (`tests/test_release_gate.py`), **not against live GitHub**. Report anything that behaves differently.

## What a release proposal holds

| Field | Example | Checked when |
|---|---|---|
| Environment | `production` (stored lowercased: GitHub treats environment names without case) | Filed, claimed, webhook linked |
| Repository and GitHub host | `acme/app` on `github.com` | Every step |
| Commit SHA | 40 lowercase hex characters | Every step |
| Ref (optional) | `refs/heads/main`, `refs/tags/v1.2.0` (annotated tags are followed) | Filed, approved, claimed: the ref must still point at the commit |
| Artifact digests | `ghcr.io/acme/app@sha256:<64 hex>` or `sha256:<64 hex>`, up to 20 | Claimed: must be exactly the approved list |
| Required checks and their conclusions | `github-actions/test` = success | Filed, approved, claimed: re-read from GitHub each time |
| Who asked | `agent:release-bot`, `pipeline:deploy`, `github-deployment:github:octocat` | Recorded and shown |
| Ticket and pull request (optional) | `ENG-12`, `#42` | Recorded in the audit chain |

All of it is in the proposal's `changes` and `before`, so the proposal digest, and every SSH-signed or passkey decision, covers it. As with issue proposals, a failed attempt rotates the proposal's nonce, so a signature can't be tried twice, and a signed decision lasts 15 minutes.

Formats are strict, so look-alikes are refused rather than normalised: environment names are ASCII letters, digits, `.`, `_` and `-` (up to 64), digests are `sha256:` with exactly 64 lowercase hex characters (no other algorithm, upper case, spaces, tags or full-width digits), artifact names are lowercase with no tag, refs are full `refs/heads/...` or `refs/tags/...` names.

## The checks, every time

At approval, and again when the deploy claims the approval, CommitGuard reads GitHub:

1. The ref (if the proposal names one) still points at the commit.
2. Every required check is on the commit, complete and `success` (for each app and name, the newest check run counts, so a re-run that is red or still running fails this).
3. No completed check run or commit status on the commit is red (`failure`, `cancelled`, `timed_out`, `action_required`, `stale`), even one that isn't required. Checks still running that aren't required are ignored: the deploy job's own check run is one of them.

Required checks are the operator's list (`COMMITGUARD_RELEASE_REQUIRED_CHECKS`) plus any the requester names; there must be at least one. Name them as `APP_SLUG/NAME` (`github-actions/test`) where you can: a bare name matches any app, and is refused if two apps report it. Commit statuses count as app `status`; anyone with permission to set commit statuses on the repository can set one.

The claim also needs, within 15 minutes of the approval, once:

4. The same repository, environment, commit and artifact digest list as approved.

**Anything different refuses the proposal for good** (state `refused`, new nonce, audited, and any GitHub run waiting on it is rejected). If GitHub can't be reached at approval, nothing changes: the proposal goes back to pending with a new nonce.

## Who can approve

- **Production releases need one person's own decision:** an SSH-signed decision (`commitguard approve <id> --sign-with KEY`) or a passkey confirmation on the review page. An unsigned approval is refused, and **production is never approved in a batch or by policy**. This is checked in the approval itself, not only in configuration.
- **Production is the default.** Every environment is production unless it is listed in `COMMITGUARD_RELEASE_NONPROD_ENVS`, and a name containing `prod` (`prod-eu`, `preprod`) is production whatever that list says (listing one is an error).
- **Non-production releases** can be approved like issue proposals, including in a signed batch, or automatically by `COMMITGUARD_RELEASE_AUTO_APPROVE` (non-production environments only; a production environment there stops the review-server at start-up). Policy approval still runs every check above.
- The account rules of issue proposals apply to an agent's release: approval from the agent's own GitHub account is refused unless signed with a key that shows a person acted ([README](../README.md#one-account-for-the-agent-and-you)).
- Agents can only file: the MCP tool `propose_release` reads (the ref, the check runs, the commit statuses and `/user`) and files a pending proposal. Its HTTP client allows only `GET` on those paths. It has no tool or HTTP route to approve, claim, or answer GitHub.
- A pipeline key can file, poll and claim; it can't approve or reject anything.

## Path 1: GitHub custom deployment protection rule

GitHub sends a `deployment_protection_rule` webhook when a job that references an environment with the rule enabled is about to run, and waits until the rule's GitHub App approves or rejects it through the API ([GitHub: create custom protection rules](https://docs.github.com/en/actions/how-tos/deploy/configure-and-manage-deployments/create-custom-protection-rules)).

**Plan limits (checked in GitHub's documentation, read November and December 2026):** custom deployment protection rules are in **public preview** and "subject to change". They work in **public repositories on every plan**; **private and internal repositories need GitHub Enterprise** ([deployments and environments](https://docs.github.com/en/actions/reference/workflows-and-actions/deployments-and-environments)). At most 6 protection rules can be enabled on one environment. They don't run for a job whose environment sets `deployment: false`. Whether GitHub Enterprise Server supports them in the version you run has **not been checked**. On GitHub Free, Pro and Team private repositories, use path 2.

### What CommitGuard does

`POST /github/webhook` on the review-server:

1. Checks `X-Hub-Signature-256` (HMAC-SHA256 of the raw body with your webhook secret) in constant time. Missing or wrong: `401`, nothing else happens.
2. Drops replays: a delivery id (`X-GitHub-Delivery`) or a body it has seen before is answered `{"duplicate": true}`. The signature covers only the body, so a captured request resent with a new delivery id is a duplicate too. A delivery that failed because GitHub couldn't be reached is forgotten, so GitHub's redelivery works.
3. Validates the repository (must be in `COMMITGUARD_GITHUB_REPOS`), environment, SHA and ref, and takes the run id only from a `deployment_callback_url` that is exactly `<your API URL>/repos/<that repository>/actions/runs/<id>/deployment_protection_rule`. The installation id in the payload isn't used: CommitGuard looks up the App's installation for the repository with its own JWT.
4. Links the run to a pending proposal the **pipeline** filed for the same repository, environment and commit (so the reviewer sees the artifact digests), or files a new one from the webhook (commit, ref and checks, no digest). An agent's proposal is never linked to a run: its digests may not be what the run builds. If filing fails (a red check, say), the run is rejected with the reason.
5. Posts a status report on the run naming the proposal.

When a person approves, CommitGuard calls `POST /repos/OWNER/REPO/actions/runs/RUN_ID/deployment_protection_rule` with `environment_name`, `state: approved` and a comment, using an installation token scoped to that one repository ([GitHub REST: review custom deployment protection rules](https://docs.github.com/en/rest/actions/workflow-runs#review-custom-deployment-protection-rules-for-a-workflow-run); only GitHub App installation tokens may call it). A rejection or a refusal sends `state: rejected`. If that call fails, the approval stands, the failure is audited and returned, and the run keeps waiting (it is never approved by mistake).

### Set it up

1. Create a GitHub App (owned by your organisation). Repository permissions: **Deployments: read and write** and **Actions: read** (GitHub's requirements for protection rules), plus **Checks: read**, **Commit statuses: read** and **Contents: read** (CommitGuard reads check runs, statuses and refs). Subscribe to **Deployment protection rule**. Webhook URL: `https://YOUR-BROKER/github/webhook`, with a random secret of at least 20 characters. Generate a private key.
2. Install the App on the repositories, and enable it as a protection rule on each environment it guards (repository settings, Environments). Turn off **Allow administrators to bypass configured protection rules** if admins shouldn't skip it.
3. On the broker's review-server:

```bash
export COMMITGUARD_GITHUB_REPOS=acme/app
export COMMITGUARD_GITHUB_APP_ID=123456                   # or the App's client id (Iv...)
export COMMITGUARD_GITHUB_APP_KEY_FILE=/config/app.pem
export COMMITGUARD_GITHUB_WEBHOOK_SECRET_FILE=/config/webhook-secret   # or COMMITGUARD_GITHUB_WEBHOOK_SECRET
export COMMITGUARD_RELEASE_REQUIRED_CHECKS=github-actions/build,github-actions/test
export COMMITGUARD_RELEASE_NONPROD_ENVS=staging,dev       # everything else is production
export COMMITGUARD_APPROVAL_SIGNERS=/config/allowed_signers   # and/or passkeys
commitguard review-server
```

The review-server must be reachable from GitHub at `/github/webhook` (put it behind HTTPS).

### Binding the artifact too

The protection rule binds the environment, the commit (GitHub pins a run to its commit) and the checks. GitHub doesn't tell the App which artifact the job will deploy. To bind the digest as well, file the proposal from the build job, and claim it in the deploy job (path 2's step does both):

```yaml
jobs:
  build:
    runs-on: ubuntu-latest
    outputs:
      digest: ${{ steps.push.outputs.digest }}
    steps:
      # ... build and push; steps.push.outputs.digest is the image digest (sha256:...)
      - name: File the release with CommitGuard (no waiting)
        env:
          COMMITGUARD_PIPELINE_KEY: ${{ secrets.COMMITGUARD_PIPELINE_KEY }}
        run: |
          pip install "commitguard-mcp==VERSION"
          commitguard release wait --file-only --remote https://broker.example \
            --repo "$GITHUB_REPOSITORY" --environment production --sha "$GITHUB_SHA" --ref "$GITHUB_REF" \
            --artifact "ghcr.io/acme/app@${{ steps.push.outputs.digest }}" --check github-actions/test
  deploy:
    needs: build
    environment: production          # the CommitGuard App is a protection rule here
    runs-on: ubuntu-latest
    steps:
      - id: gate
        uses: bharathg217/commitguard/release-gate@COMMIT_SHA
        with:
          review-server: https://broker.example
          pipeline-key: ${{ secrets.COMMITGUARD_PIPELINE_KEY }}
          environment: production
          artifacts: ghcr.io/acme/app@${{ needs.build.outputs.digest }}
          checks: github-actions/test
          commitguard-version: VERSION
      - run: ./deploy.sh "ghcr.io/acme/app@${{ steps.gate.outputs.digest }}"
```

The webhook links the deploy run to the build job's proposal (same repository, environment and commit). After a person approves it, GitHub starts the deploy job, and its gate step finds the approved proposal and claims it.

## Path 2: a gate step that works on every plan

`commitguard release wait` (or the composite action at `release-gate/action.yml`) runs in the deploy job, before deploying:

1. Files the release with the review-server (`POST /releases`, authenticated with a pipeline key), or finds a pending or approved-and-unclaimed proposal for exactly the same repository, environment, commit, ref and digests.
2. Polls (`GET /releases/<id>`, every `--interval` seconds, up to `--timeout`) until it is approved. Rejected, refused or expired: the step fails.
3. Claims the approval (`POST /releases/<id>/claim`). The review-server re-reads GitHub and checks the claim names exactly what was approved.
4. Checks that the answer names exactly the repository, environment, commit and digests the step asked for (fail closed), then writes `proposal_id`, `sha`, `digest` (the first artifact) and `artifacts` (JSON) to `$GITHUB_OUTPUT`.

```yaml
  deploy:
    needs: build
    runs-on: ubuntu-latest
    steps:
      - id: gate
        uses: bharathg217/commitguard/release-gate@COMMIT_SHA
        with:
          review-server: https://broker.example
          pipeline-key: ${{ secrets.COMMITGUARD_PIPELINE_KEY }}
          environment: production
          artifacts: ghcr.io/acme/app@${{ needs.build.outputs.digest }}
          checks: |
            github-actions/build
            github-actions/test
          ticket: ENG-12
          commitguard-version: VERSION
      - run: ./deploy.sh "ghcr.io/acme/app@${{ steps.gate.outputs.digest }}"
```

Deploy by the digest the step outputs, never by a tag. The action takes `GITHUB_REPOSITORY`, `GITHUB_SHA` and `GITHUB_REF`, so run it on a push to a branch or tag (a pull request's `refs/pull/...` ref is refused). Pin the action to a commit SHA and `commitguard-version` to an exact release; the release gate first ships in the release after 0.4.0.

On the review-server, make a pipeline key and configure its hash (only the hash is stored), plus GitHub read access (a GitHub App as in path 1, or `COMMITGUARD_REVIEWER_GITHUB_TOKEN` with read access to checks, statuses and contents):

```bash
commitguard new-agent-key deploy          # prints a key and "deploy=<sha256>"; the same format
export COMMITGUARD_PIPELINE_KEYS=deploy=<sha256>
```

Store the key as the `COMMITGUARD_PIPELINE_KEY` secret. A pipeline key isn't an agent key: the MCP server doesn't accept it, and the review-server accepts it only on `/releases`.

## Agents

With `COMMITGUARD_GITHUB_TOKEN` and `COMMITGUARD_GITHUB_REPOS` set on the MCP server, agents get `propose_release(repo, environment, sha, artifacts, rationale, evidence, ref?, required_checks?, ticket?, pull_request?)`. The agent's token needs read access to checks, commit statuses and contents. Filing refuses a ref that doesn't point at the SHA, or a commit whose required checks aren't all green. An approved agent proposal is shipped when a pipeline's gate step asks for exactly the same release; an agent's text (rationale, evidence) is shown to the reviewer as untrusted text, after the machine-read facts.

## The audit chain

Each step is audited with the proposal id, and the proposal entry carries the ticket, pull request, repository, commit, ref, environment and digests: `release_proposed` → `approve` (or `reject`, `release_refused`) → `github_deployment_reviewed` → `released`. `commitguard release trail ENG-12` (or a proposal id) prints the chain for a ticket.

## What's guaranteed

On CommitGuard's path, with the [broker](BROKER.md) deployment:

- No release proposal is approved without a person, for a production environment: no unsigned approval, no batch, no policy approval.
- An approval is used once, within 15 minutes, by a claim that names exactly the approved repository, environment, commit and digests, after GitHub shows the same ref and green checks. Anything else refuses it for good.
- A GitHub run gated by the protection rule is approved only after a person approves a proposal for its exact repository, environment and commit, and after the same checks.
- Webhooks without a valid signature change nothing; replayed ones change nothing.
- The agent's side can only read GitHub (allowlist tested), and the MCP server never loads the approval code (tested).

## What isn't

- **Path 2 is cooperative.** A workflow is code: anyone who can change it (or run another workflow with the same secrets) can deploy without the gate step, unless the deploy's credentials are out of their reach. Keep deploy credentials where only the gated job can use them: an environment secret behind protection rules (environment secrets on private repositories need GitHub Pro, Team or Enterprise), or a cloud role whose trust policy names the environment. CommitGuard holding the deploy credential and releasing it only for an approved claim is not built yet.
- **Digests are compared, not fetched.** CommitGuard compares the digest the deploy step reports with the approved one; it doesn't read your registry. Deploy by the output digest, never by a tag.
- **The protection rule alone doesn't bind the artifact** (GitHub doesn't say what a job will deploy). Add the gate step in the deploy job for that.
- **Between the claim and the deploy**, nothing is re-checked. The claim hands the deploy the approved commit and digests to deploy.
- **Callbacks are best effort.** If GitHub can't be told about an approval, the run keeps waiting (re-run it after the cause is fixed, and approve the new proposal). A pending proposal that expires (24 hours) doesn't reject its waiting run.
- **Replay detection** uses the delivery id and a hash of the body. A genuine new event with a byte-identical body would be treated as a duplicate; GitHub's documentation doesn't say whether that can happen.
- **Check identity is a name** (plus the app slug when you use `APP/NAME`). Commit statuses can be set by anyone with permission to write statuses on the repository. At most 1,000 check runs (10 pages) are read per commit, and GitHub lists check runs only from the 1,000 most recent check suites of a commit.
- **Pipeline keys can see the status** of any release proposal, and a pipeline key that claims with wrong values refuses that proposal (fail closed, so a leaked key can withdraw approvals). Keep the keys secret.
- **Plans and previews:** see path 1's plan limits. GitHub can change preview APIs.
- **Tested against fakes, not live GitHub**, and GitHub Enterprise Server support for protection rules isn't checked.
- No signed approval attestation for cluster admission (Kyverno, Sigstore policy-controller) yet.
