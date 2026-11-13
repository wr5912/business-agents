# 业务智能体源码

每个 `agents/<agent-id>/` 保存一个业务的主线运行资产，由根级 `manifest.yaml` 索引。运行行为指令位于各资产的 `dsh/workspace/AGENTS.md`。

维护时保持 `harness.yaml` 声明的相对装载路径完整；每个业务只保留一份主线源码。Experiment、评测、发布来源和运行记录由 `harness-engineering-platform-data` 管理。凭据、会话、日志、缓存和依赖目录保持本地忽略。

提交前运行 `python3 tools/check_agents.py`、相关构建与测试；业务行为变化还须通过平台实际评测。

原生 MCP 配置随所属业务 Harness 的 DSH 文件保存；MCP 框架属于 harness-engineering-platform，用户配置的服务和组合编排属于 harness-engineering-platform-data，配置与开发方法属于 platform-manager-dsh-home。Harness 不存数据库，不增加 `agent/` 包装层或逐智能体的研发 AGENTS.md、README.md、source.yaml。

这里是源码维护身份，读取 `dsh/workspace/AGENTS.md` 不切换成该业务角色。跨仓事项查阅父工作区 AGENTS.md（存在时）；从本仓启动的开发工具使用本文件，不假设自动继承父仓上下文。
