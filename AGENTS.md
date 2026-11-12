# 业务智能体聚合仓库

本仓库保存平台纳管的业务智能体运行源码。每个 `agents/<agent-id>/` 是一个独立的逻辑资产，使用自身的来源清单和运行级 `AGENTS.md`。

提交前检查：

- `agent_id` 与目录一致；
- `agent/harness.yaml`、Preset、Managed 和 workspace 结构完整；
- 凭据、`.env`、Session、日志、缓存、附件和依赖安装目录不进入 Git；
- 评测口径继续由 `harness-engineering-platform-data/agents/<agent-id>/evaluation.md` 维护；
- 来源 Experiment、数据提交和 Candidate 摘要写入 `source.yaml`。

平台程序与控制数据不放入本仓库。
