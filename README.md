# business-agents

业务智能体聚合仓库。每个 `agents/<agent-id>/` 对应一个业务，`agent/` 是该业务唯一可提取的主分支运行资产，`source.yaml` 固定来源 Experiment、数据提交和源码摘要。仓库不在业务目录内保存特性分支或并列版本；实验过程、评测定义、Run、Evaluation、Export 和平台控制配置由 `harness-engineering-platform-data` 管理。

每个运行资产保留原生 Candidate 相对目录，平台按 `manifest.yaml` 的 `path` 和 `source` 装载。运行依赖和凭据按目标环境准备，不提交 `.env`、`node_modules`、Session 或本机状态。

运行 `python3.10 tools/check_agents.py` 检查所有业务的身份、来源、装载路径、内容摘要以及目录结构；运行 `python3.10 -m unittest discover -s tools -p 'test_*.py'` 验证校验器。修改源码后必须同步更新该业务的 `source.yaml` 摘要并重新执行平台实际评测。
