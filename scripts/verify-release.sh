#!/usr/bin/env bash
# Verify a downloaded release before you run it on a client box.
# Usage: scripts/verify-release.sh <tag> <binary-file>
# Needs: cosign, gh (for the attestation check, optional), sha256sum.
# Download SHA256SUMS, SHA256SUMS.sigstore.json and the binary from the release first.
set -euo pipefail
tag=${1:?usage: $0 <tag> <binary-file>}
bin=${2:?usage: $0 <tag> <binary-file>}
repo=ShawnStephens517/ctf_serve
dir=$(dirname "$bin")

# 1. The checksum file was signed by this repo's release workflow, for this tag.
cosign verify-blob \
  --bundle "$dir/SHA256SUMS.sigstore.json" \
  --certificate-identity "https://github.com/${repo}/.github/workflows/release.yml@refs/tags/${tag}" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  "$dir/SHA256SUMS"

# 2. The binary matches the signed checksum list.
(cd "$dir" && grep " $(basename "$bin")\$" SHA256SUMS | sha256sum -c -)

# 3. SLSA build provenance (optional, needs gh and network).
if command -v gh >/dev/null; then
  gh attestation verify "$bin" --repo "$repo"
fi
echo "OK: $bin is the binary built by the release workflow for $tag"
