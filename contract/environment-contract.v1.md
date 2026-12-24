# 业务环境合同 v1.0.0

| 配置层 | 归属与生效范围 |
| --- | --- |
| Harness 根的 `deployment.env.example` | 业务仓在 `agents/<agent-id>/` 或独立变体根声明公开参数、默认值和填写说明 |
| 同目录 `harness.yaml` 的 `credential_environment_keys` | 允许解析的凭据名称。值由所属环境提供 |
| 数据仓 `config/deployment.yaml` 的 `runtimeEnvironment` | 平台宿主解析托管实例覆盖项 |
| 独立包 `config/deployment.env` | 运维在目标环境配置当前智能体 |

键以大写字母开头，后续可含大写字母、数字和下划线。覆盖时保留显式空值。模型凭据与提供方绑定。托管 MCP 使用当前授权登记，独立 MCP 使用目标连接。平台数据库口令和网关共享 Token 仅供平台内部使用。

Web 实例默认 HTTP、无需登录。访问协议与登录方式独立配置。修改资产声明后重载托管实例或重新导出独立包。独立现场配置变更后在安装目录运行 `./dsh-dev up --replace`。

字段和作用域见[程序仓环境定义](https://github.com/wr5912/harness-engineering-platform/blob/feat/PLATFORM-quasi-production-20261122/packages/host/hep-context/contracts/environment-schema.ts)。当前 Harness 文件结构见[资产合同 v3](asset-contract.v3.schema.json)，历史来源见[变更记录](CHANGELOG.md)。
