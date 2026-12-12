# Releasing and verifying CommitGuard

## Cut a release

1. On a branch, bump the version in `pyproject.toml` and `src/commitguard/__init__.py` (they must match), plus the image tags in `docs/CLIENTS.md`.
2. If dependencies changed: `make lock` and commit `requirements.lock`.
3. Open a pull request. CI must pass and the change needs a review.
4. Merge it. That is the release decision, one tap in the GitHub app or on the web. `tag-release.yml` then sees the new version, creates tag `vX.Y.Z` on the merged commit and starts `release.yml` on it. No one tags by hand. Pushing a signed tag yourself still works the same way.
5. The `release` workflow then:
   - runs the CI gate again on the tagged commit, on Linux (the commit already passed Linux and Windows on `main`, and macOS nightly or on a manual run, so a runner shortage on one OS can't block a release);
   - builds the wheel and sdist once, writes `SHA256SUMS` and a CycloneDX SBOM, and signs SLSA build provenance;
   - builds `linux/amd64` and `linux/arm64` images on a base pinned by digest, pushes them to `ghcr.io/bharathg217/commitguard`, scans them with Trivy, signs them with cosign (keyless) and attests their provenance;
   - publishes to PyPI through trusted publishing (the `pypi` environment; no token stored anywhere);
   - creates the GitHub Release with every file and the verification commands.

If any step fails, nothing after it runs: PyPI is deliberately last, after the image is built, scanned, signed and verified, because a PyPI version can never be re-uploaded. A failed PyPI upload can be re-run from the Actions page; a version number can never be re-used on PyPI, so fix forward with a new patch version.

One-time setup for the container: after the first release, open the package on GitHub (Your profile → Packages → commitguard → Package settings) and set visibility to **Public**, so anyone can pull and verify it.

## Verify a release (anyone can do this)

```bash
make demo-verify VERSION=0.3.0      # or: demos/verify_release.sh 0.3.0
```

That checks, in order:

1. **PyPI attestation.** PyPI records which repository and workflow uploaded the file; `pypi-attestations` verifies the Sigstore signature over it.
2. **GitHub build provenance.** `gh attestation verify <wheel> --repo bharathg217/commitguard` proves the file was built by this repository's release workflow from a specific commit.
3. **Container signature.** `cosign verify` with the release workflow's identity.
4. **Container provenance.** `gh attestation verify oci://ghcr.io/bharathg217/commitguard:<version> --repo bharathg217/commitguard`.

## Rollback

- **PyPI users:** pin the previous version (`pip install commitguard-mcp==0.2.0`). If a release is broken, yank it on PyPI (Manage → Release → Yank) so new installs skip it, then publish a fixed patch version.
- **Container / Cloud Run:** deploy the previous image by digest, not by tag:
  `gcloud run services update commitguard-demo --region us-central1 --image <registry>/commitguard@sha256:<previous digest>`.
  The digests are on each GitHub Release page. Then confirm `commitguard_build_info{version=...}` on `/metrics` shows the old version.
- **Proposals in flight** are unaffected by a rollback: the queue and audit log are in the database, and the schema has not changed between 0.2 and 0.3.

## Repository settings that complete the picture

These are settings on GitHub, not files, so the owner turns them on once:

- **Branch protection on `main`:** require a pull request, require the `ci` checks (`Lint…`, `Tests…`, `Safety eval gate`, `Performance budgets`, `Dependencies, secrets and IaC`, `Container…`) and CodeQL, require signed commits, block force pushes.
- **Tag protection:** only maintainers can create `v*` tags.
- **Environment `pypi`:** required reviewer (you), deployment limited to `v*` tags.
- **Security:** enable Dependabot alerts, secret scanning and push protection, and private vulnerability reporting.
