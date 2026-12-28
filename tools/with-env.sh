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
  # 单仓工具继承调用方已分配的暂存。业务资产仓只保存 Harness 和研发文件。
  if [[ "${TMPDIR:-}" != /* || ! -d "$TMPDIR" || -L "$TMPDIR" ]]; then
    echo '业务工具需要调用方提供实体 .tmp 暂存目录（TMPDIR）' >&2
    exit 2
  fi
  physical_tmp="$(CDPATH= cd -- "$TMPDIR" && pwd -P)"
  case "$physical_tmp" in
    "$hep_env_root"|"$hep_env_root/"*) echo '业务资产仓禁止保存命令暂存' >&2; exit 2 ;;
    */.tmp/*) ;;
    *) echo '业务工具的 TMPDIR 须位于已分配的 .tmp 下' >&2; exit 2 ;;
  esac
  if [[ "$TMPDIR" != "$physical_tmp" ]]; then
    echo '业务工具的 TMPDIR 须使用实体路径' >&2
    exit 2
  fi
  export TMPDIR TMP="$TMPDIR" TEMP="$TMPDIR" PYTHONDONTWRITEBYTECODE=1
  export XDG_CACHE_HOME="$TMPDIR/xdg-cache" npm_config_cache="$TMPDIR/npm-cache"
  export PYTEST_ADDOPTS="${PYTEST_ADDOPTS:-} -o cache_dir=\"$TMPDIR/pytest\""
fi
exec "$@"
