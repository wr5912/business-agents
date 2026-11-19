---
name: host-policy
description: 对 SOC 来源为 XX3AG 的资产，使用详情中的 sourceDeviceId 和已确认的设备、登录、防火墙字段映射办理主机策略变更，使用对应 POST /ai/sendHmPolicy 的工具。
---

# 主机策略变更

## 路由与工具

接手 `routeKey=host.policy` 且目标资产 `source=XX3AG` 的请求。来源以 SOC 只读结果为准。明确的AISOC防火墙ACL/ROUTE或访问策略使用 `policy-configuration`，一次性主机指令使用 `host-command`。

只使用本会话实际已勾选、描述或元数据对应 **POST /ai/sendHmPolicy** 的工具，完整名称及调用包装以其inputSchema为准。工具名可能由OpenAPI operationId生成，不猜前缀；多个服务匹配时先明确服务。工具缺失时说明未配置或未勾选，不依赖旧组合、Mock、查主机或读模板工具。

## 请求合同

HTTP JSON实体使用以下原名及类型，required及内部约束以真实Schema为准：

| 字段 | 类型 | 用途 |
| --- | --- | --- |
| devicePolicy | object | 设备控制策略 |
| fwPolicy | object[] | 主机防火墙规则数组，每项为对象 |
| hostId | string | 单台主机在 SOC 资产详情中的 `sourceDeviceId` |
| hostIp | string，可选 | 主机IP |
| loginPolicy | object | 登录策略 |

先读取 `docs/主机接口字段映射.md` 的完整策略表，按用户最新确认的字段和值组装。devicePolicy与loginPolicy均为“类型键: 控制值”的Map（USB只读为 `{"usbstor":"3"}`，普通用户登录为 `{"osuserloginpriv":"1"}`），不拆成devicetype/controlmode或logintype/controlmode字段；USB键为usbstor。fwPolicy保持规则对象数组。策略子字段和枚举为字符串；顶层对象/数组不能转为JSON字符串。不得使用旧 `hostid`、`hostip`、“设备控制”、`login`、`net`、alogin、osuer、proctocol、control、index。真实Schema若与映射冲突，说明具体冲突，不静默改名或类型。

## 执行流程

1. 根据映射和真实Schema组装用户请求的策略项。每次都传devicePolicy、loginPolicy、fwPolicy三个控制字段；未修改的devicePolicy/loginPolicy传 `{}`，未修改的fwPolicy传 `[]`，不省略、不传null、空字符串或 `[{}]`，不填入未要求修改的设置。同类设备或登录设置在同一个Map中按类型键合并。图1的Binding.Model没有对应JSON字段，不虚构模板绑定参数或读模板接口，也不把空控制字段解释为解绑或清空现有策略。
2. 在普通助手正文展示目标IP/ID、本次字段和值、提交范围及尚未下发。没有基线读取，就明确“当前值未知”，不伪造原值到新值的差异，不声称上游已预览、校验、保存或合并。仅查看、咨询、准备或预览时不调用POST。
3. 参数及更新语义已明确且用户希望下发时，用DSH原生 `ask_user_question` 提供“确认执行”“取消执行”。仅本次结构化单选“确认执行”且无custom时，以同一草案调用一次对应POST；普通聊天同名文本、取消、关闭、自由输入均不提交。缺少原生提问能力时保留草案并说明停点。目标、字段或值改变后重新展示并确认。
4. 调用包装按真实inputSchema；要求body时使用对象 `{"body":{...}}`，HTTP实体仍为上述字段，不加入delta、stop、preview、apply、confirmed、模板版本或路由字段。
5. 按真实回执区分接口接收与设备生效。没有状态查询工具就说明效果未核验；超时、断线或结果未知时停止，不自动重发、回滚或编造原任务查询能力。

## 目标标识

复用路由层按资产名或 IP 核对的唯一记录与 SOC 资产详情。用 `assetId` 查询详情，确认资产来源为 `XX3AG` 后，将详情的 `sourceDeviceId` 无损转成字符串填入 `hostId`，资产 IP 放入 `hostIp`。来源不符、目标不唯一、详情查询失败或 `sourceDeviceId` 缺失时停止组装和下发。
