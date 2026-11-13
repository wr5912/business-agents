# business-agents

业务智能体的主线运行源码，入口由 [manifest.yaml](manifest.yaml) 定位。每个 `agents/<agent-id>/` 保持 `harness.yaml` 声明的原生装载结构。

平台控制数据、Experiment、评测与发布来源在 [harness-engineering-platform-data](https://github.com/wr5912/harness-engineering-platform-data) 管理。依赖和凭据在目标环境准备。

开发与运行环境使用 Node.js 24.9+、Python 3.10+。运行 `python3 tools/check_agents.py` 检查资产结构，`python3 -m unittest discover -s tools` 测试检查工具，`pnpm install --frozen-lockfile && pnpm build && pnpm test` 构建并测试业务插件；平台集成测试需设置 `HARNESS_PROGRAM_ROOT`。

本地独立实例联调时，让运行包的 `assets/{managed,presets,workspace}` 链接到本仓库 `agents/security-operations-expert/dsh/` 下的同名目录，`assets/harness.yaml` 链接到对应业务的 `harness.yaml`；链接仅建在运行包侧，本仓库仍提交真实文件。更新当前协作分支后运行 `pnpm build && pnpm check:build && pnpm test`，再在运行包中执行 `./agent restart`，由启动脚本刷新独立运行适配。运行包与本仓库保持相邻，连接配置、会话和报告留在运行包 `state/`，不随业务源码提交。
