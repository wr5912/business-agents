# 业务插件公开合同 v1.0.0

业务仓维护原生 Preset、Profile、业务插件及其配置。程序仓维护 DSH Runtime、通用代理与装载工具。插件由业务 Harness 的 `loadable_assets` 定位，模块入口由原生 Preset 或 Profile 声明。运行时共享的 MCP 连接、工具发现、资源读取和重连使用 DSH 公开 MCP 接口。

| 面 | 公开接入方式 |
| --- | --- |
| Host 装载 | Cordis 插件的 `apply`、`Config`、`inject`、效果清理接口 |
| Host 能力 | DSH 公开的会话、模型适配、设置、WebServer、工作区、工具、MCP 客户端/资源与 Typert 注册接口 |
| Web 客户端 | DSH 公开的连接、远程接口、资源与 UI 插槽，按原生客户端包声明装载 |
| 业务产物 | 仓内资产根相对路径和原生装载清单，使用与锁定 DSH 兼容的包公开 exports |

工作区扩展可通过包的公开 JSON 导出登记固定业务源码。登记锁定不超过 1 MiB 的 JSON 冻结制品的字节数和 SHA-256。制品包含可复现的上游版本、整树摘要、运行入口以及每个相对文件的原字节、长度和 SHA-256。发布核验并携带该固定制品，运行按相同路径和字节物化文件闭包。

## 外部依赖清单

- Node.js 和 Python 标准库按目标 Runtime 约束使用；本地编译依赖与运行时依赖分别声明。
- DSH 公开包包括 `@deepseek-ai/cordis`、`@deepseek-ai/schemastery`、`@deepseek-ai/dsh-llm`、`@deepseek-ai/dsh-session`、`@deepseek-ai/dsh-settings`、`@deepseek-ai/dsh-host-webserver`、`@deepseek-ai/dsh-api-*`、`@deepseek-ai/dsh-client-*`、`@deepseek-ai/dsh-mcp-*`、`@deepseek-ai/dsh-tools` 和 `@deepseek-ai/dsh-typert-*`。每次发布依照锁定 DSH 发行包的实际公开 exports 和目标角色核对；前缀描述公开 API 家族，具体包依赖须逐项声明。
- 托管 Runtime 和独立 Runtime 的第三方白名单以其标准依赖锁和角色投影为准。Node 依赖由业务包声明，再用目标 Runtime 的 `runtime/adapters/dsh-container/standalone-deps/package-lock.json` 及角色选择核对。Python 包以业务依赖声明和目标 Runtime 锁定环境核对。L2 工具和浏览器随独立包或工具镜像的角色交付。
- 平台和业务构建仅通过上述公开依赖与资产合同交互。宿主内部模块、共享存储、容器控制、未发布的目录结构和平台私有源码属于其所有者的实现。

变更新增依赖前先确认目标 Runtime 角色和目标架构的离线闭包。合同版本和顺序见 [变更记录](CHANGELOG.md)。
