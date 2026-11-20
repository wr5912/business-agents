---
name: host-command
description: 对 SOC 来源为 XX3AG 的资产，使用详情中的 sourceDeviceId 和已确认的指令映射办理主机指令下发，使用对应 POST /ai/sendHmCmd 的工具。
---

# 主机指令

## 路由与工具

接手 `routeKey=host.command` 且目标资产 `source=XX3AG` 的请求。来源以 SOC 只读结果为准。明确的EDR/SOC动作、actionKey、执行点、封禁IP或漏洞扫描交给 `emergency-action`。

只使用本会话实际注册的 `host-management` 分组中对应 **POST /ai/sendHmCmd** 的工具，完整名称及调用包装以该工具的 inputSchema 为准。缺项时说明该分组未开放的具体操作。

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

按工作区 AGENTS.md 的“主机目标与来源”使用 `soc-readonly` 核对资产，并复用同一会话已核实的详情。批量逐台核对，单个 `hostIp` 不代表多个目标 IP，不使用 `all` 扩大范围。
