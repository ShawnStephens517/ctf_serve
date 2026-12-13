#!/usr/bin/env bash
# Fail if a default (non-loot) ctf_serve binary contains any upload/loot code or strings.
# Usage: scripts/noloot.sh file...
set -euo pipefail
[ "$#" -gt 0 ] || { echo "usage: $0 file..." >&2; exit 2; }
markers=(
  'internal/loot'          # package symbols survive -s -w via the Go symbol table
  'upload-dir' 'drop-links' 'drop-ttl' 'log-file' 'log-max-size' '--manifest'
  'upload.js' 'upload.css' 'Upload complete' 'to this drop box'
)
fail=0
for f in "$@"; do
  for m in "${markers[@]}"; do
    if grep -aqF -- "$m" "$f"; then
      echo "FAIL: $f contains loot-only string: $m" >&2
      fail=1
    fi
  done
done
[ "$fail" -eq 0 ] && echo "ok: no loot-only strings in $*"
exit "$fail"
