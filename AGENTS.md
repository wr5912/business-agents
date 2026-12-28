# 业务智能体源码

七仓集成时，从本仓启动 Codex 先读 `../../AGENTS.md` 的「研发任务分流」，按控制仓路径读取相应 Skill。

【判断】以源码维护身份工作。`agents/<agent-id>/dsh-home/AGENTS.md` 是运行指令。保持 `harness.yaml` 声明的原生相对路径，变体独立于主线。需求与验收标准跟随业务资产维护。仅在 [README](README.md) 和现有合同中维护通用研发入口。

【判断】本仓负责业务装配、专属插件和原生 MCP 声明。共用业务包归 `dsh-business-plugins`，编排归数据仓，执行器归程序仓。管理助手通过平台接口查阅已授权数据。个人开发机使用 `<用户名>-dev`，两业务仓都跟踪各自的同名远端分支。业务变更经 PR 或 MR 合入受保护的 `main`，只提交本次工作范围。

临时智能体使用 `zz-test-<runid>` 和 `ephemeral`，测试资产不进入 `main`。凭据可随唯一所属配置入 Git，数据库口令和网关共享 Token 留在平台。运行会话、日志和依赖按本地资产管理。

按 [README](README.md) 运行资产检查、相关构建和测试。业务行为变更按 `evaluation_path` 实测，记录来源提交、评测文件摘要和证据。交付前运行 `hep check`，失败时按检查规则修复或登记带理由和期限的豁免。授权推送后核对目标分支提交。

研发指引、生成物、运行记录与提交格式见 C-AGENTS-01、C-SSOT-06、C-SEC-01、C-COMMIT-01。

跨仓替换按[七仓退役治理](https://github.com/wr5912/hep-lab/blob/feat/PLATFORM-quasi-production-20261122/REVIEW.md#架构演进与退役治理)核对消费链、兼容和旧入口。

按[七仓文档原则](https://github.com/wr5912/hep-lab/blob/feat/PLATFORM-quasi-production-20261122/REVIEW.md#文档保留与退役)逐段精简本仓说明。保留业务意图、验收和排故依据，运行规则由实际加载的指令与 Skill 维护。
