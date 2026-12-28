#!/usr/bin/env bash
# 统一解析并导出业务 Harness 的 Node/Python 运行环境。
# 使用方式：source tools/hep-env.sh，或调用 tools/with-env.sh <命令>。

if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
  echo "请 source tools/hep-env.sh，或使用 tools/with-env.sh 执行命令" >&2
  exit 2
fi

hep_env_absolute() {
  case "$1" in
    ''|/*) printf '%s\n' "$1" ;;
    '~') printf '%s\n' "$HOME" ;;
    '~/'*) printf '%s/%s\n' "$HOME" "${1#??}" ;;
    *) printf '%s/%s\n' "$PWD" "$1" ;;
  esac
}
hep_env_root="$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
HARNESS_PROGRAM_ROOT=$(hep_env_absolute "${HARNESS_PROGRAM_ROOT:-}")
HARNESS_ASSET_ROOT=$(hep_env_absolute "${HARNESS_ASSET_ROOT:-}")
HARNESS_MANAGER_DSH_HOME=$(hep_env_absolute "${HARNESS_MANAGER_DSH_HOME:-}")
export HARNESS_PROGRAM_ROOT HARNESS_ASSET_ROOT HARNESS_MANAGER_DSH_HOME
hep_env_program=${HARNESS_PROGRAM_ROOT:-}
if [[ -z "$hep_env_program" ]]; then
  hep_env_workspace="$(CDPATH= cd -- "$hep_env_root/../.." && pwd -P)"
  if [[ -x "$hep_env_workspace/tools/hep-lab" && -f "$hep_env_workspace/.hep/sources.json" ]]; then
    hep_env_program="$hep_env_workspace/harness-engineering-platform"
  fi
fi
if [[ -n "$hep_env_program" && -f "$hep_env_program/packages/tooling/hep-deploy/platform-support/tool-env.sh" ]]; then
  export HARNESS_PROGRAM_ROOT="$hep_env_program"
  source "$hep_env_program/packages/tooling/hep-deploy/platform-support/tool-env.sh" || return 2
  export HEP_ENV_ROOT="$hep_env_root"
  return 0
fi

hep_env_pick() {
  local requested="$1"
  shift
  if [[ -n "$requested" ]]; then
    [[ -x "$requested" ]] || { echo "环境变量指定的可执行文件不存在或不可执行：$requested" >&2; return 2; }
    printf '%s\n' "$requested"
    return 0
  fi
  local candidate
  for candidate in "$@"; do
    if [[ -x "$candidate" ]]; then
      printf '%s\n' "$candidate"
      return 0
    fi
  done
  return 1
}

HEP_NODE="$(hep_env_pick "${HEP_NODE:-${HARNESS_NODE:-}}" \
  "${HARNESS_PROGRAM_ROOT:-}/.hep/toolchain/installed/node/bin/node" \
  "$hep_env_root/.hep/state/node/bin/node" \
  "$(command -v node 2>/dev/null || true)")" || {
  echo "找不到 Node.js。请设置 HEP_NODE，或准备程序仓 .hep/toolchain/installed/node/bin/node。" >&2
  return 2
}
HEP_NODE=$(hep_env_absolute "$HEP_NODE")

HEP_PYTHON="$(hep_env_pick "${HEP_PYTHON:-${HARNESS_PYTHON:-}}" \
  "${HARNESS_PROGRAM_ROOT:-}/runtime/python/bin/python3" \
  "$hep_env_root/.hep/state/python/bin/python3" \
  "/usr/bin/python3.10" \
  "$(command -v python3 2>/dev/null || true)")" || {
  echo "找不到 Python 3.10+。请设置 HEP_PYTHON，或准备 runtime/python/bin/python3。" >&2
  return 2
}
HEP_PYTHON=$(hep_env_absolute "$HEP_PYTHON")

if [[ -n "${HEP_PNPM:-}" ]]; then
  HEP_PNPM="$(hep_env_pick "$HEP_PNPM")" || return 2
else
  HEP_PNPM="$(hep_env_pick "" \
    "${HARNESS_PROGRAM_ROOT:-}/runtime/pnpm/bin/pnpm" \
    "$(command -v pnpm 2>/dev/null || true)")" || HEP_PNPM=""
fi
HEP_PNPM=$(hep_env_absolute "${HEP_PNPM:-}")
HEP_LFX_PYTHON=$(hep_env_absolute "${HEP_LFX_PYTHON:-}")
HEP_DSH=$(hep_env_absolute "${HEP_DSH:-}")
HARNESS_DSH_ENTRY=$(hep_env_absolute "${HEP_DSH:-${HARNESS_DSH_ENTRY:-}}")

HEP_NODE="$HEP_NODE" HEP_PYTHON="$HEP_PYTHON" "$HEP_NODE" -e '
const [major, minor, patch] = process.versions.node.split(".").map(Number)
if (!(major === 24 && (minor > 22 || minor === 22 && patch >= 3) ||
      major === 26 && (minor > 13 || minor === 13 && patch >= 1) || major > 26)) {
  console.error(`Node.js 版本不兼容：${process.versions.node}；需要 ^24.22.3 或 >=26.13.1`)
  process.exit(2)
}
' || return 2
"$HEP_PYTHON" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 2)' || {
  echo "Python 版本过低：$($HEP_PYTHON --version 2>&1)；需要 3.10+" >&2
  return 2
}

export HEP_ENV_ROOT="$hep_env_root"
export HEP_NODE HEP_PYTHON HEP_PNPM HEP_LFX_PYTHON HEP_DSH HARNESS_DSH_ENTRY HARNESS_NODE="$HEP_NODE" HARNESS_PYTHON="$HEP_PYTHON" HEP_ENV_ACTIVE=1 HEP_ENV_VERSION=1
export PATH="$hep_env_root/tools:$(dirname -- "$HEP_NODE"):$(dirname -- "$HEP_PYTHON")${HEP_PNPM:+:$(dirname -- "$HEP_PNPM")}:${PATH:-}"
export PYTHONDONTWRITEBYTECODE="${PYTHONDONTWRITEBYTECODE:-1}"
