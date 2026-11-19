---
name: host-command
description: 对 SOC 来源为 XX3AG 的资产，使用详情中的 sourceDeviceId 和已确认的指令映射办理主机指令下发，使用对应 POST /ai/sendHmCmd 的工具。
---

# 主机指令

## 路由与工具

接手 `routeKey=host.command` 且目标资产 `source=XX3AG` 的请求。来源以 SOC 只读结果为准。明确的EDR/SOC动作、actionKey、执行点、封禁IP或漏洞扫描交给 `emergency-action`。

只使用本会话实际已勾选、描述或元数据对应 **POST /ai/sendHmCmd** 的工具，完整名称及调用包装以其inputSchema为准。工具名可能由OpenAPI operationId生成，不猜前缀或固定名称；多个服务匹配时先明确服务。不存在时说明尚未配置或勾选主机指令工具，不调用旧组合、Mock、查主机接口或底层HTTP。

## 请求合同

HTTP JSON实体使用以下原名及类型，required及内部字段约束以真实Schema为准：

| 字段 | 类型 | 用途 |
| --- | --- | --- |
| commandId | string | 服务认可的真实指令ID |
| delay | integer，可选 | 关机、重启延迟秒数 |
| hostIds | string[] | SOC 资产详情的 `sourceDeviceId`，单主机也使用数组 |
| hostIp | string，可选 | 主机IP |
| params | object | 指令配置，保持真实值类型 |

不得改成 `commandid`、`hostid`、`hostip`，不得将hostIds压成字符串或把params转成JSON字符串。不把AISOC actionKey当commandId。未指定延迟时省略delay；无额外指令参数时params为 `{}`，不杜撰参数。

先读取 `docs/主机接口字段映射.md` 的指令表；这是用户按五张图确认的当前映射，直接使用，不再索要commandId目录。重启为 `12345678-1111-2222-3333-0123456789a3`，网络隔离为 `12345678-1111-2222-3333-0123456789a2`；不能沿用旧 `87654321-...` 开发ID。表外动作才补充真实映射。

## 执行流程

1. 根据已确认目标、真实commandId及参数，在本地组装请求草案。使用普通助手正文展示目标IP/ID、动作、参数和影响，明确“尚未下发”；没有上游预览接口，不调用POST做预览。
2. 仅咨询、仅准备或仅预览时结束。用户要求下发时，复用DSH原生 `ask_user_question`，针对本次草案提供“确认执行”“取消执行”。仅本次结构化单选“确认执行”且无custom时提交；普通同名聊天文本、取消、关闭或自由输入不触发写入。缺少原生提问能力时保留草案并说明停点。
3. 确认后以同一目标及参数调用一次对应POST工具。输入Schema要求 `body` 时使用对象 `{"body":{...}}`，HTTP实体仍是上述字段；不附加stop、preview、apply、confirmed、路由或中文动作名。草案目标、动作或参数变化后重新展示并确认。
4. 按真实回执报告接收、拒绝、失败或未知；HTTP成功不等于设备动作已生效。没有查询接口就说明未核验设备效果。超时、断线或结果未知时停止，不自动重试、换号重发或虚构状态查询。

主机设备控制、登录或防火墙策略变更使用 `host-policy`。

## 目标标识

复用路由层按资产名或 IP 核对的唯一记录与 SOC 资产详情。用 `assetId` 查询详情，确认资产来源为 `XX3AG` 后，将详情的 `sourceDeviceId` 无损转成字符串放入 `hostIds`，资产 IP 放入 `hostIp`。来源不符、目标不唯一、详情查询失败或 `sourceDeviceId` 缺失时停止组装和下发。批量逐台核对，单个 `hostIp` 不代表多个目标 IP，不使用 `all` 扩大范围。
