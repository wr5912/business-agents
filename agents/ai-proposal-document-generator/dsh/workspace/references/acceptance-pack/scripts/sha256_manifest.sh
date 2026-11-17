#!/usr/bin/env bash
set -euo pipefail
ROOT="$(pwd)"
OUT="$ROOT/SHA256SUMS.txt"
if [ "$#" -ge 1 ]; then OUT="$1"; fi
cd "$ROOT"
find . -type f ! -path './SHA256SUMS.txt' ! -name '*.zip' -print0 | sort -z | xargs -0 sha256sum > "$OUT"
echo "Wrote $OUT"
