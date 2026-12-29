# 业务资产合同变更记录

## Harness 3.0.0

当前开发、运行及发布使用 [Harness v3 合同](asset-contract.v3.schema.json)。工作树及固定提交以各自目录中的合同校验，版本目录仅列出当前装载格式。原生 Profile、Preset、Skill 和运行指令均位于 `dsh-home/`。任务文件种子通过 `project_workspace.path` 声明，公开环境模板使用资产根的 `deployment.env.example`。

受控编译通过 `asset_builds` 保存原生插件入口、工具链及制品摘要。变更合同后核对项目检查、平台装载和交付产物。

## 目录及发布 1.4.0

仓库索引、发布清单和算力变体使用 [资产元数据合同](asset-contract.v1.schema.json)。`manifest.yaml` 的 `status` 决定当前启用的智能体，`home_example` 声明其首页示例。发布清单文件版本为 `2`，定义交付时选择的资产。变体登记通过 `variant.json` 绑定已提交的资产来源。验证样例位于 [fixtures/](fixtures/)。

公开插件及实例配置分别遵循[插件合同](plugin-contract.v1.md)和[环境合同](environment-contract.v1.md)。
