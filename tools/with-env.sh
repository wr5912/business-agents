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
if declare -F hep_command_storage >/dev/null; then
  hep_command_storage "$hep_env_root"
else
  for storage in "$hep_env_root/.tmp" "$hep_env_root/.hep" "$hep_env_root/.hep/cache"; do
    [[ ! -L "$storage" ]] || { echo "业务仓存储位置须为实体目录：$storage" >&2; exit 2; }
    (umask 077; mkdir -p -- "$storage")
  done
  TMPDIR="$(mktemp -d "$hep_env_root/.tmp/business.XXXXXX")"
  export TMPDIR XDG_CACHE_HOME="$hep_env_root/.hep/cache" PYTHONDONTWRITEBYTECODE=1
fi
exec "$@"
