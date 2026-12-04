#!/usr/bin/env bash
# Supply-chain demo: prove a published CommitGuard release was built by this repository's
# release workflow, from a tagged commit, and has not been changed since.
#   demos/verify_release.sh 0.2.0
set -euo pipefail
VERSION="${1:-0.2.0}"
REPO="bharathg217/commitguard"
WHEEL="commitguard_mcp-${VERSION}-py3-none-any.whl"
B=$'\033[1m'; G=$'\033[32m'; E=$'\033[0m'

echo "${B}1. PyPI: who published commitguard-mcp ${VERSION}?${E}"
curl -fsS "https://pypi.org/integrity/commitguard-mcp/${VERSION}/${WHEEL}/provenance" \
  | python3 -c 'import sys,json; [print("   publisher:", b["publisher"]) for b in json.load(sys.stdin)["attestation_bundles"]]'

echo "${B}2. Cryptographic check of that attestation (Sigstore)${E}"
python3 -m pip install -q "pypi-attestations==0.0.32"
python3 -m pypi_attestations verify pypi --repository "https://github.com/${REPO}" "pypi:${WHEEL}" \
  && echo "   ${G}OK: the file on PyPI was built and uploaded by ${REPO}'s release workflow${E}"

if command -v gh >/dev/null && gh release view "v${VERSION}" --repo "$REPO" >/dev/null 2>&1; then
  echo "${B}3. GitHub build provenance for the wheel (SLSA)${E}"
  tmp=$(mktemp -d); gh release download "v${VERSION}" --repo "$REPO" --pattern "$WHEEL" --dir "$tmp"
  gh attestation verify "$tmp/$WHEEL" --repo "$REPO" && echo "   ${G}OK${E}"
  if command -v cosign >/dev/null; then
    echo "${B}4. Container image signature (cosign, keyless)${E}"
    cosign verify "ghcr.io/bharathg217/commitguard:${VERSION}" \
      --certificate-identity-regexp "^https://github.com/${REPO}/.github/workflows/release.yml@refs/tags/v" \
      --certificate-oidc-issuer https://token.actions.githubusercontent.com >/dev/null && echo "   ${G}OK: signed by the release workflow${E}"
    gh attestation verify "oci://ghcr.io/bharathg217/commitguard:${VERSION}" --repo "$REPO" && echo "   ${G}OK${E}"
  fi
else
  echo "   (steps 3-4 apply to releases from v0.3.0 on, which add GitHub attestations and a signed image)"
fi
