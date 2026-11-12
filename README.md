# business-agents

业务智能体聚合仓库，按 Agent 与版本保存可追溯的 DSH Harness 源码。[资产清单](manifest.yaml)区分当前对象与历史对象。

目录 `agents/<agent-id>/agent/` 保存所选运行源码，其余版本位于同一 Agent 的 `versions/`。每个资产保留原生 Candidate 相对目录，来源与内容摘要在同级 `source.yaml` 维护。评测定义、Run、Evaluation、Export 和平台控制配置由 `harness-engineering-platform-data` 管理。

运行依赖和凭据按目标环境准备，不提交 `.env`、`node_modules`、Session 或本机状态。

运行 `python3.10 tools/check_agents.py` 检查全部源码的身份、来源、装载路径和内容摘要；运行 `python3.10 -m unittest discover -s tools -p 'test_*.py'` 验证校验器。运行效果需通过匹配平台和 DSH Runtime 的实际评测核对。
