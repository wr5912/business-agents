#!/usr/bin/env bash
set -euo pipefail
source "$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)/hep-env.sh"
if [[ $# -eq 0 ]]; then
  echo "用法：tools/with-env.sh <命令> [参数...]" >&2
  exit 2
fi
case "$1" in
  node) set -- "$HEP_NODE" "${@:2}" ;;
  python|python3) set -- "$HEP_PYTHON" "${@:2}" ;;
  pnpm) [[ -n "${HEP_PNPM:-}" ]] || { echo "未找到已生效的 pnpm" >&2; exit 2; }; set -- "$HEP_PNPM" "${@:2}" ;;
esac
exec "$@"
