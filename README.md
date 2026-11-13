# business-agents

业务智能体的策划设计、需求、验收标准与主线 Harness 资产，入口由 [manifest.yaml](manifest.yaml) 定位。每个 `agents/<agent-id>/` 保持 `harness.yaml` 声明的原生装载结构，并由 active Agent 的 `evaluation_path` 指向当前业务 Case。

平台控制数据、Experiment、Run、Decision、发布来源与历史证据在 [harness-engineering-platform-data](https://github.com/wr5912/harness-engineering-platform-data) 管理；该仓库通过 registry 锁定本仓库提交，不复制当前需求或验收正文。依赖和凭据在目标环境准备。

开发与运行环境使用 Node.js 24.9+、Python 3.10+。运行 `python3 tools/check_agents.py` 检查资产结构，`python3 -m unittest discover -s tools` 测试检查工具，`pnpm install --frozen-lockfile && pnpm build && pnpm test` 构建并测试业务插件；平台集成测试需设置 `HARNESS_PROGRAM_ROOT`。
