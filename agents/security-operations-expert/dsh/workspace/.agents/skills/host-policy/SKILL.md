---
name: host-policy
description: 按IP从AISOC取得主机ID，按已确认的设备、登录、防火墙字段映射修改主机策略，使用对应 POST /ai/sendHmPolicy 的工具；不读取不存在的模板接口。
---

# 主机策略变更

## 路由与工具

接手 `routeKey=host.policy` 的请求。用户明确选择主机服务时沿用该选择；来源不明确时由路由层通过AISOC只读资产目录核对。主机防火墙策略归本Skill；明确的AISOC防火墙ACL/ROUTE或访问策略使用 `policy-configuration`，一次性主机指令使用 `host-command`。

只使用本会话实际已勾选、描述或元数据对应 **POST /ai/sendHmPolicy** 的工具，完整名称及调用包装以其inputSchema为准。工具名可能由OpenAPI operationId生成，不猜前缀；多个服务匹配时先明确服务。工具缺失时说明未配置或未勾选，不依赖旧组合、Mock、查主机或读模板工具。

## 请求合同

HTTP JSON实体使用以下原名及类型，required及内部约束以真实Schema为准：

| 字段 | 类型 | 用途 |
| --- | --- | --- |
| devicePolicy | object | 设备控制策略 |
| fwPolicy | object[] | 主机防火墙规则数组，每项为对象 |
| hostId | string | 单台主机ID |
| hostIp | string，可选 | 主机IP |
| loginPolicy | object | 登录策略 |

先读取 `docs/主机接口字段映射.md` 的完整策略表，按用户最新确认的字段和值组装。devicePolicy与loginPolicy均为“类型键: 控制值”的Map（USB只读为 `{"usbstor":"3"}`，普通用户登录为 `{"osuserloginpriv":"1"}`），不拆成devicetype/controlmode或logintype/controlmode字段；USB键为usbstor。fwPolicy保持规则对象数组。策略子字段和枚举为字符串；顶层对象/数组不能转为JSON字符串。不得使用旧 `hostid`、`hostip`、“设备控制”、`login`、`net`、alogin、osuer、proctocol、control、index。真实Schema若与映射冲突，说明具体冲突，不静默改名或类型。

ID来源已由用户确认：按目标IP从AISOC只读资产目录取得主机ID后POST，不再索要额外映射证明。使用实际目录中对应 GET /soc/asset/list 的工具（当前原名 `list_soc_asset`）或已装载的同路径只读资源，核对完整分页和IP，取唯一目标记录的资产ID（当前响应assetId或id，以实际定义为准），无损转为字符串填hostId，hostIp带目标IP。复用本轮已查结果或用户提供的可信ID/IP；sourceRef不代替资产ID。无匹配、多候选、缺ID或响应不完整时补充目标，不自动选第一条。主机服务只有两个POST，不存在查ID或读取当前策略的前置接口。

## 执行流程

1. 根据映射和真实Schema组装用户请求的策略项。每次都传devicePolicy、loginPolicy、fwPolicy三个控制字段；未修改的devicePolicy/loginPolicy传 `{}`，未修改的fwPolicy传 `[]`，不省略、不传null、空字符串或 `[{}]`，不填入未要求修改的设置。同类设备或登录设置在同一个Map中按类型键合并。图1的Binding.Model没有对应JSON字段，不虚构模板绑定参数或读模板接口，也不把空控制字段解释为解绑或清空现有策略。
2. 在普通助手正文展示目标IP/ID、本次字段和值、提交范围及尚未下发。没有基线读取，就明确“当前值未知”，不伪造原值到新值的差异，不声称上游已预览、校验、保存或合并。仅查看、咨询、准备或预览时不调用POST。
3. 参数及更新语义已明确且用户希望下发时，用DSH原生 `ask_user_question` 提供“确认执行”“取消执行”。仅本次结构化单选“确认执行”且无custom时，以同一草案调用一次对应POST；普通聊天同名文本、取消、关闭、自由输入均不提交。缺少原生提问能力时保留草案并说明停点。目标、字段或值改变后重新展示并确认。
4. 调用包装按真实inputSchema；要求body时使用对象 `{"body":{...}}`，HTTP实体仍为上述字段，不加入delta、stop、preview、apply、confirmed、模板版本或路由字段。
5. 按真实回执区分接口接收与设备生效。没有状态查询工具就说明效果未核验；超时、断线或结果未知时停止，不自动重发、回滚或编造原任务查询能力。

## 目标标识

目标名由路由层解析为 `assetId` 与资产 IP。本Skill按解析结果填 `hostId`、`hostIp`，保留原有按 IP/ID 取得主机ID的分支；不自行按名称匹配，名称零匹配或多候选时不组装草案、不提交。
