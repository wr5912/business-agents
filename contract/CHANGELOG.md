# 业务资产合同变更记录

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
