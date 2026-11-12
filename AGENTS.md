# 业务智能体聚合仓库

本仓库保存平台纳管的业务智能体运行源码。每个 `agents/<agent-id>/` 是一个独立的逻辑资产，使用自身的来源清单和运行级 `AGENTS.md`。

提交前检查：

- `agent_id` 与目录一致；
- `agent/harness.yaml`、Preset、Managed 和 workspace 结构完整；
- 凭据、`.env`、Session、日志、缓存、附件和依赖安装目录不进入 Git；
- 评测口径继续由 `harness-engineering-platform-data/agents/<agent-id>/evaluation.md` 维护；
- 来源 Experiment、数据提交和源码摘要写入资产同级的 `source.yaml`；根级 `manifest.yaml` 只索引资产位置与当前/历史状态。

运行 `python3.10 tools/check_agents.py` 检查全量资产。修改源码后核对来源、更新该资产的摘要并重新执行实际评测；历史来源保持明确，不把静态校验当作业务通过。

平台程序与控制数据不放入本仓库。
