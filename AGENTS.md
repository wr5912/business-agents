# 业务智能体源码

每个 `agents/<agent-id>/` 保存一个业务的设计、当前验收口径和主线运行资产，由根级 `manifest.yaml` 索引。`tools/check_agents.py` 核对 active Agent 的 `evaluation_path` 和 Harness 声明。运行行为指令在 v1 位于 `dsh/workspace/AGENTS.md`，在 v2 位于 `dsh/AGENTS.md`。

【判断】算力变体独立保存在 `agents/<agent-id>/variants/<variant-id>/`，该目录的 `harness.yaml` 与原生 `dsh/` 并列。主线资产范围排除根级 `variants/`。登记文件 `variant.json` 固定父版和变体资产提交，名称变更不改变运行来源。

【判断】保持 `harness.yaml` 声明的相对装载路径完整。需求、定义、验收标准和主线 Harness 以文件维护。运行事实按域迁入 PostgreSQL，大对象保存在 artifacts。Run 必须保存本仓库提交与评测文件摘要，后续编辑只影响新 Run。DSH Session 和 HOME 保持原生，会话、日志、缓存和依赖目录仍按本地运行资产管理。参见程序仓 `harness-engineering-platform` 的 ADR-0001（`docs/adr/0001-data-ownership.md`）。

测试智能体和临时数据不进 `main`。运行时创建的临时智能体统一使用 `zz-test-<runid>` 和 `ephemeral` 保留类。

凭据可随所属配置纳入 Git。同一份凭据只能有一个所有者，平台内部密钥（数据库口令、网关共享 Token）不注入业务实例。

提交前运行 `python3 tools/check_agents.py`、相关构建与测试；业务行为变化还须通过平台实际评测。
用户授权推送时，完成验证后推送到约定远端和分支，再核对远端提交。

原生 MCP 声明随所属业务 Harness 的 DSH 文件保存。MCP 框架属于 harness-engineering-platform，组合编排由 harness-engineering-platform-data 保存，服务运行登记和凭据由 PostgreSQL 管理，配置与开发方法属于 platform-manager-dsh-home。保持现有原生装载结构，不增加 `agent/` 包装层或逐智能体的研发 AGENTS.md、README.md、source.yaml。

这里是源码维护身份，读取业务运行指令不切换成该业务角色。跨仓事项查阅父工作区 AGENTS.md（存在时）；从本仓启动的开发工具使用本文件，不假设自动继承父仓上下文。

完成任务前运行 `hep check`。发现失败时先修复，或按检查规则登记带理由和期限的豁免。参见程序仓 `harness-engineering-platform` 的 ADR-0002（`docs/adr/0002-checks.md`）。

研发指引、生成物、运行记录与提交格式分别见 C-AGENTS-01、C-SSOT-06、C-SEC-01、C-COMMIT-01。
