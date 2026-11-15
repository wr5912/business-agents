#!/usr/bin/env bash
set -euo pipefail
source "$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)/hep-env.sh"
if [[ $# -eq 0 ]]; then
  echo "用法：tools/with-env.sh <命令> [参数...]" >&2
  exit 2
fi
exec "$@"
