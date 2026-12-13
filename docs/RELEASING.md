# Releasing and verifying ctf_serve

A release binary can be trusted on a client engagement only if you can prove
where it came from. Every release gives you four things:

| Artifact | What it proves |
|---|---|
| `SHA256SUMS` + `SHA256SUMS.sigstore.json` | The checksum list was signed by this repo's release workflow for this exact tag (Sigstore keyless signing, no long-lived key to steal). |
| SLSA build provenance (GitHub attestation, one per binary) | Which commit, workflow and runner built the file. |
| `ctf_serve.spdx.json`, `ctf_serve.cdx.json` | SBOM: every Go module compiled in. Attested for the linux/amd64 binary. |
| Reproducible build | Anyone can rebuild from the tag and get the same bytes. |

## Verify a download

```sh
tag=v0.2.0
gh release download "$tag" -R ShawnStephens517/ctf_serve -D rel
scripts/verify-release.sh "$tag" rel/ctf_serve_linux_amd64
```

The script checks the Sigstore signature (needs `cosign`), the SHA-256, and
the provenance (`gh attestation verify`). Manual form:

```sh
cosign verify-blob --bundle SHA256SUMS.sigstore.json \
  --certificate-identity "https://github.com/ShawnStephens517/ctf_serve/.github/workflows/release.yml@refs/tags/$tag" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS
```

## Rebuild it yourself

```sh
git checkout "$tag"
scripts/build-release.sh "$tag" out      # needs the Go version in go.mod
diff out/SHA256SUMS rel/SHA256SUMS && echo identical
```

How it stays reproducible: `-trimpath` (no build paths), `-buildvcs=false`
(no git timestamps), `-buildid=` (no content-derived id), CGO off, `go.mod`
pins the exact toolchain, `-mod=readonly`, and the version is passed with
`-X main.version`. CI proves it on every PR (`scripts/repro-check.sh` builds
from two checkout paths) and the release workflow rebuilds on a second runner
and refuses to publish if the hashes differ.

## Cut a release (maintainer)

1. Merge to `main`, confirm CI is green (size cap, no-loot strings, govulncheck).
2. Optional dry run: Actions, "Release", "Run workflow" on `main`. It builds,
   rebuilds, signs and attests, but publishes nothing.
3. `git tag -s v0.x.y && git push origin v0.x.y`. The workflow refuses tags
   that are not on `main`.

## Known limits

- Actions are pinned to major tags, not commit SHAs. Dependabot is enabled
  for `github-actions`; pinning to SHAs is a follow-up (it needs the SHAs
  looked up with network access to GitHub).
- Attestations and keyless signing need a repo that can use GitHub
  Attestations and Sigstore's public instance (public repos: yes; private
  repos need a plan that supports attestations).
- macOS and Windows binaries are signed by Sigstore only, not Apple or
  Authenticode, so Gatekeeper and SmartScreen will still warn.
- The SBOM comes from `go.mod` and `go.sum`; the project has one dependency
  (`spf13/pflag`) plus the Go standard library.
