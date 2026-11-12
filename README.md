# business-agents

业务智能体聚合仓库。当前包含从 Harness 数据工作区活动 Candidate 整理出的 20 个 DSH Agent 资产。

目录 `agents/<agent-id>/agent/` 保存运行源码；评测定义、Run、Evaluation、Export 和平台控制配置仍由 `harness-engineering-platform-data` 管理，来源关系记录在每个 Agent 的 `source.yaml` 和根级 `manifest.yaml`。

运行依赖和凭据按目标环境准备，不提交 `.env`、`node_modules`、Session 或本机状态。
