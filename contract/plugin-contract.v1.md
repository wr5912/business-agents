# 业务插件公开合同 v1.0.0

业务仓维护原生 Preset、Profile、专属插件及制品选择。[业务插件仓](https://github.com/wr5912/dsh-business-plugins/blob/feat/PLATFORM-quasi-production-20261122/README.md)维护共用源码和测试。程序仓维护 DSH Runtime、通用代理与装载工具。插件由业务 Harness 的 `loadable_assets` 定位，模块入口由原生 Preset 或 Profile 声明。运行时共享的 MCP 连接、工具发现、资源读取和重连使用 DSH 公开 MCP 接口。

| 面 | 公开接入方式 |
| --- | --- |
| Host 装载 | Cordis 插件的 `apply`、`Config`、`inject`、效果清理接口 |
| Host 能力 | DSH 公开的会话、模型适配、设置、WebServer、工作区、工具、MCP 客户端/资源与 Typert 注册接口 |
| Web 客户端 | DSH 公开的连接、远程接口、资源与 UI 插槽，按原生客户端包声明装载 |
| 业务产物 | 仓内资产根相对路径和原生装载清单，使用与锁定 DSH 兼容的包公开 exports |

工作区扩展可通过包的公开 JSON 导出登记固定业务源码。登记锁定不超过 1 MiB 的 JSON 冻结制品的字节数和 SHA-256。制品包含可复现的上游版本、整树摘要、运行入口以及每个相对文件的原字节、长度和 SHA-256。发布核验并携带该固定制品，运行按相同路径和字节物化文件闭包。

## 独立包装配角色

业务模块可在源码以静态 `export const standaloneProjection` 明确声明独立包的装配方式。 `native-v1` 保留执行入口、依赖注入和模块字节，适用于独立与托管环境均须生效的原生插件。 `platform-only-v1` 适用于依赖平台服务的插件。该角色须直接导出 `apply` 函数，可直接导出静态 `inject` 数组。独立包会清空这两处，保留其他公开导出。托管 Runtime 按原生 Profile 原样装载。

未声明的现有版本继续使用原有兼容规则。当前插件不通过模块名、目录名或是否含某段业务文案分配角色。声明使用上述版本字符串，动态表达式或未知版本在独立初始化时明确报错。

## 依赖与交付

- 共用制品按 `plugins/artifacts.json` 及相应文件摘要核对。跨域依赖限于[工作区锁](https://github.com/wr5912/hep-lab/blob/feat/PLATFORM-quasi-production-20261122/.hep/workspace.lock.yaml)批准的公开平台包，按精确版本和公开导出装载。
- 各包逐项声明构建与运行依赖。核对锁定 DSH 的实际 `exports`、目标 Runtime 的角色和架构，以及 Node、Python 的离线依赖。解释器通过目标环境 `PATH` 解析。
- 独立交付核对[运行依赖锁](https://github.com/wr5912/harness-engineering-platform/blob/feat/PLATFORM-quasi-production-20261122/packages/runtime/hep-business-runtime/adapter/standalone-deps/package-lock.json)与角色投影。版本顺序见[变更记录](CHANGELOG.md)。
