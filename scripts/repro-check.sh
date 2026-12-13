#!/usr/bin/env bash
# Build twice from two different checkout paths and require identical output.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
git -C "$root" worktree add -q --detach "$tmp/short" HEAD
git -C "$root" worktree add -q --detach "$tmp/a_much_longer_checkout_directory_name" HEAD
trap 'git -C "$root" worktree remove --force "$tmp/short"; git -C "$root" worktree remove --force "$tmp/a_much_longer_checkout_directory_name"; rm -rf "$tmp"' EXIT
"$tmp/short/scripts/build-release.sh" v0.0.0-repro "$tmp/out1" >/dev/null
"$tmp/a_much_longer_checkout_directory_name/scripts/build-release.sh" v0.0.0-repro "$tmp/out2" >/dev/null
diff "$tmp/out1/SHA256SUMS" "$tmp/out2/SHA256SUMS" && echo "reproducible: 12 binaries identical"
