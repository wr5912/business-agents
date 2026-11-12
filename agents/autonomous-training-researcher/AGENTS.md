# autonomous-training-researcher

本目录维护 Agent `autonomous-training-researcher` 的 Harness。运行资产保留 `agent/harness.yaml` 声明的相对路径；行为指令位于 `agent/dsh/workspace/AGENTS.md`。

评测口径由数据仓库 `agents/autonomous-training-researcher/evaluation.md` 单处维护；历史对象按 `source.yaml` 的数据提交读取。其他版本位于 `versions/`，通过其固定来源和同一评测合同验证。

修改后执行 `python3.10 tools/check_agents.py` 并通过平台实际评测。凭据、会话、依赖安装目录和运行状态保持本地忽略。
