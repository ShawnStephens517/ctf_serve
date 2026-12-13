#!/usr/bin/env bash
# Reproducible release build. Same inputs -> byte-identical binaries, on any
# machine and in any checkout path, as long as the Go toolchain version matches
# (go.mod pins it with a `toolchain` line).
#
# Usage: scripts/build-release.sh <version> <outdir>
set -euo pipefail
version=${1:?usage: $0 <version> <outdir>}
out=${2:?usage: $0 <version> <outdir>}
mkdir -p "$out"
out=$(cd "$out" && pwd)
cd "$(dirname "$0")/.."

export CGO_ENABLED=0 GOFLAGS=-mod=readonly
for os in linux macos windows; do
  goos=$os; [ "$os" = macos ] && goos=darwin
  for arch in amd64 arm64; do
    for variant in standard loot; do
      name="ctf_serve_${os}_${arch}"
      tags=""
      if [ "$variant" = loot ]; then name="${name}_loot"; tags="loot"; fi
      [ "$os" = windows ] && name="${name}.exe"
      # -trimpath: no build paths. -buildvcs=false: no git state or timestamps.
      # -buildid=: no content-derived build id. -s -w: stripped (size cap).
      GOOS=$goos GOARCH=$arch go build -trimpath -buildvcs=false -tags "$tags" \
        -ldflags "-s -w -buildid= -X main.version=${version}" \
        -o "$out/$name" ./cmd/ctf_serve
    done
  done
done
(cd "$out" && sha256sum ctf_serve_* | LC_ALL=C sort -k2 > SHA256SUMS)
cat "$out/SHA256SUMS"
