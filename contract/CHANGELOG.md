# 业务资产合同变更记录

## 1.4.0（目录及发布合同）

`release-manifest.yaml` 的文档版本升为 `2`。发布清单声明资产规则，启用的智能体由 `manifest.yaml` 中的 `status` 确定。历史介质按固定业务提交取得其原合同。Harness 文档版本独立演进。

## 3.0.0

[原生 Harness v3 合同](asset-contract.v3.schema.json)将当前资产的 HOME 固定为 `dsh-home/`。Profile、Skill、Preset 和运行指令在 HOME 内仍沿用原生相对路径。先验证业务资产与平台消费者，再更新来源登记。历史 v1 和 v2 继续按固定提交读取。

## 2.0.0

[`harness.yaml` v2](asset-contract.v2.schema.json) 的 `schema_version` 为 `'2.0'`。仓库索引、发布清单和变体登记继续使用原有合同。可参照[声明样例](fixtures/harness-native-home.yaml)。

| 目录或文件 | 用途 |
| --- | --- |
| `dsh/AGENTS.md`、`dsh/skills/`、`dsh/references/` | 业务实例的 DSH HOME 指令、技能和参考资料 |
| `dsh/profiles/<web 或 sdk>/package.json` | 原生 Profile，声明并引用同目录的 `harness-bundle` |
| `dsh/profiles/<web 或 sdk>/cordis.patch.yml` | Profile 设置的初始文件，实例保留后续原生修改 |
| `dsh/profiles/<web 或 sdk>/harness-bundle/` | Profile Bundle、Preset 和业务插件 |
| `project/` | 可选的任务文件种子，由 `project_workspace.path` 声明 |
| `deployment.env.example` | 可公开的部署环境变量模板 |

历史 v1 提交仍以自身的 `dsh/workspace/`、`dsh/presets/` 和 `dsh/managed/` 复现。迁移时将用户级指令和技能移到 DSH HOME，将任务文件移到独立的 `project/`，并按所选 Profile 更新插件引用和制品声明。目标运行器须具备 v2 装载能力。

## 1.3.0

算力变体在 `agents/<agent-id>/variants/<variant-id>/` 使用独立的原生 Harness。可在资产提交固定后通过 [`variant.json` 样例](fixtures/variant-registration.json) 对照 `#/$defs/variantRegistration` 登记，文件版本为整数 `1`。原有文档合同保持兼容。

## 1.2.0

`harness.yaml` 可声明 `asset_builds`。受控编译按 Managed 入口保存制品来源、工具链和摘要，供固定版本装载和审读核验。未使用受控编译的 Harness 可省略该字段。

## 1.1.0

`manifest.yaml` 可声明一条 `home_example`。业务仓维护示例文案、入口提示词和所属智能体、原生插件、评测 Case。平台展示该声明，并在启动前通过既有原生接口核对安装与 Case。旧资产可省略此字段，文档内的 `schema_version` 保持为 `1`。

## 1.0.0

首个版本化合同支持原生 Harness、仓库索引和发布清单。业务仓保存 [JSON Schema](asset-contract.v1.schema.json) 与 [合同样例](fixtures/)，平台从锁定的业务仓读取同一份 schema。

| 文件 | JSON Schema 入口 | 文件内版本 |
| --- | --- | --- |
| `harness.yaml` | `#/$defs/harness` | 字符串 `'1.0'` |
| `manifest.yaml` | `#/$defs/manifest` | 整数 `1` |
| `release-manifest.yaml` | `#/$defs/releaseManifest` | 整数 `1` |

标准 `$id` 路径中的 `1.0.0` 是合同 semver。消费者注册本地 schema 并按片段选取文档类型。v1 拒绝未定义字段和错误类型。原生 Profile 的插件自有配置仍由其公开 API 负责。涉及跨文件身份、装载路径和真实文件存在性的检查在读取 schema 后执行。历史来源 `provenance.archive_manifest` 仅作注记。

合同变更先在业务仓新增可选声明和样例，再更新直接消费者及版本锁。删除字段或更改既有类型与含义前提升大版本，先完成双方兼容性核对。发布或装载按声明的兼容范围使用实际合同版本。未知字段保持按所支持的合同版本处理。

公开插件及实例配置见 [插件合同](plugin-contract.v1.md) 和 [环境合同](environment-contract.v1.md)。
