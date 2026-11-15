# business-agents

本仓库专门存储和版本管理业务智能体的 Harness 资产，以及对应的业务设计、需求和当前验收标准。[manifest.yaml](manifest.yaml) 索引各业务智能体，[release-manifest.yaml](release-manifest.yaml) 定义 active Agent 的发布 allowlist；每个 `agents/<agent-id>/` 保存一份主线资产，由 `harness.yaml` 声明原生装载入口，active Agent 的 `evaluation_path` 指向当前业务验收文件。发布来源统一使用 [GitHub](https://github.com/wr5912/business-agents) 的固定提交；运行时不根据本机地址切换来源。

| 路径 | 内容 |
| --- | --- |
| `agents/<agent-id>/harness.yaml` | 智能体身份与资产装载声明 |
| `agents/<agent-id>/evaluation.md` | 当前业务需求、Case 与验收标准 |
| `agents/<agent-id>/dsh/workspace/` | 运行指令、Skill 及业务参考资料 |
| `agents/<agent-id>/dsh/presets/` | 原生 DSH Preset 与工具选择 |
| `agents/<agent-id>/dsh/managed/` | Profile、业务插件和 MCP 客户端连接配置 |
| `tools/` | 仓库资产维护工具 |

[XX设备真实MCP接入与内网调试交接说明](agents/security-operations-expert/dsh/workspace/docs/XX设备真实MCP接入与内网调试交接说明.md) 随安全运营智能体的工作区资产维护和交付。

业务智能体通过 DSH 原生 MCP 客户端连接平台服务；连接地址及工具选择随所属 Harness 保存。MCP 服务框架、LFX 和组合执行器由 `harness-engineering-platform` 维护并在平台端运行；用户创建的组合、服务配置、执行记录、Run、Decision、发布来源与历史证据由 `harness-engineering-platform-data` 管理，通过 registry 锁定本仓库提交；配置和开发方法由 `platform-manager-dsh-home` 维护。Harness 保持文件形式，不存入数据库。

通过平台的资产导入、评测和部署入口使用本仓库的 Harness。独立部署保持智能体生命周期独立，使用平台组合服务仍需网络连接平台。依赖与凭据在目标环境准备；会话、报告、日志和缓存留在实例运行目录。

业务构建、资产检查与测试统一使用 Node.js 24.9+、Python 3.10+。所有命令通过 `tools/hep-env.sh` 生效 `HEP_NODE`、`HEP_PYTHON`、`HEP_PNPM` 及对应 `HARNESS_*` 变量；直接执行命令时使用 `tools/with-env.sh <命令> ...`，不要依赖当前 Shell 的裸解释器。运行 `tools/with-env.sh python3 tools/check_agents.py` 检查资产结构，`tools/with-env.sh python3 -m pytest -q tools` 测试检查工具，`tools/with-env.sh pnpm install --frozen-lockfile && tools/with-env.sh pnpm build && tools/with-env.sh pnpm test` 构建并测试业务插件。位于五仓工作区时，环境入口自动使用程序仓的统一环境。

分页巡检、固定资料研究与训练任务的共用源码位于 `shared/task-runtime.mjs`；`pnpm build` 将其物化到四个 Harness 的 `dsh/managed/task-runtime.mjs`，`pnpm check:build` 核对产物。
