# 业务智能体源码

每个 `agents/<agent-id>/` 保存一个业务的主线运行资产，由根级 `manifest.yaml` 索引。运行行为指令位于各资产的 `dsh/workspace/AGENTS.md`。

维护时保持 `harness.yaml` 声明的相对装载路径完整；每个业务只保留一份主线源码。Experiment、评测、发布来源和运行记录由 `harness-engineering-platform-data` 管理。凭据、会话、日志、缓存和依赖目录保持本地忽略。

提交前运行 `python3 tools/check_agents.py`、相关构建与测试；业务行为变化还须通过平台实际评测。
