#!/usr/bin/env bash
# Fail if any ctf_serve binary exceeds the size cap (default 15 MB = 15,000,000 bytes).
# Usage: scripts/sizecheck.sh [max_bytes] file...
set -euo pipefail
max=15000000
if [[ "${1:-}" =~ ^[0-9]+$ ]]; then max=$1; shift; fi
[ "$#" -gt 0 ] || { echo "usage: $0 [max_bytes] file..." >&2; exit 2; }
fail=0
for f in "$@"; do
  size=$(wc -c < "$f")
  printf '%-48s %10d bytes (%.2f MB)\n' "$f" "$size" "$(echo "$size/1000000" | bc -l)"
  if [ "$size" -gt "$max" ]; then echo "  FAIL: over the ${max}-byte limit" >&2; fail=1; fi
done
exit "$fail"
