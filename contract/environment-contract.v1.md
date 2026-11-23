# 业务环境合同 v1.0.0

| 声明 | 所有者与作用域 |
| --- | --- |
| `dsh/workspace/deployment.env.example` | 业务 Harness 声明该智能体的公开参数、默认值和说明 |
| `harness.yaml` 的 `credential_environment_keys` | 业务 Harness 声明允许解析的实例环境变量名称，凭据值随所属配置管理 |
| `config/deployment.yaml` 的 `runtimeEnvironment` | 数据仓对托管环境施加业务参数和目标配置，按智能体实例解析 |
| 独立包 `config/deployment.env` | 目标环境覆盖所导出智能体的公开参数和实例配置 |
| `HEP_LLM_PROVIDER`、`HEP_LLM_MODEL`、`HEP_LLM_REASONING_EFFORT` | 平台和实例可用的模型选择，统一配置入口维护 |
| `HEP_LLM_API_KEY_FILE`、`HEP_LLM_API_KEY_PROVIDER` | 同一配置层绑定模型凭据文件与模型提供方，实例只得到其提供方的配置 |
| `HEP_MCP_GROUP_URL`、`HEP_MCP_GROUP_URL_FILE`、`HEP_AUTH_MODE` | 实例范围的已发布 MCP 地址或认证配置，由统一入口解析 |
| `HEP_DATABASE_URL_FILE`、`HEP_GATEWAY_SHARED_TOKEN_FILE` | 平台内部引用，由平台进程消费。业务资产使用各自登记的 MCP 凭据 |

业务环境键使用大写字母、数字和下划线，并以字母开头。可公开的值由 `deployment.env.example` 提供；实例配置覆盖默认值，显式空值保留。实例凭据按各自所有者解析，托管 MCP 连接使用当前平台登记，独立 MCP 连接使用目标环境配置。模型和 MCP 凭据可在唯一所属配置中维护，回执与日志按运行证据用途管理。

`HEP_NODE`、`HEP_PYTHON` 和 `HEP_PNPM` 用于研发环境选定工具版本。平台工件由统一配置入口和平台的版本锁确定，运行插件通过 `PATH` 调用解释器。修改业务声明后重载托管实例或重新导出独立包；独立现场配置变更可以通过启动器重启生效。

平台字段名称、类型与作用域由程序仓的 `platform/env/schema.mts` 定义。使用 `hep config explain --json` 查看实际解析结果。资产文件形状见 [JSON Schema](asset-contract.v1.schema.json)。
