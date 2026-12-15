# SOC ACL match 合同

先确定执行设备。示例仅说明形状，不提供业务默认值；占位设备和地址不可直接发送，策略值以本次意图和实时合同为准。

## 单条全局 IPv4 ACL 新增：`changes` 业务对象

仅当当前会话实际发现的 Schema 同时公布 `changes` 的业务对象和完整变更数组，且本次为单台设备新增一条全局 ACL 时，才可使用业务对象。MCP 的 `changes.oneOf` 保留 `[object, array]` 两个分支；对象分支声明两套互斥的地址字段：

- 正常使用 `sourceAddresses`、`destinationAddresses`。两端各传一个原生非空数组，每项是 IPv4 或 IPv4 CIDR 字符串（前缀长度 0–32）。源、目的主机名按 [Skill 的端点解析规则](../SKILL.md#1-分开流量端点和执行设备) 先解析为 IPv4；CIDR（含 `/32`）按原地址及掩码传入，不归一网络地址、不展开、不拆成多条规则。保留各端完整地址列表，不转成 JSON 字符串。
- 旧 `sourceIp`、`destinationIp` 只兼容，各填一个不带掩码的 IPv4 地址，必须完整成对。数组字段也必须完整成对；两套字段不得混用。候选工具旧 `srcIp`、`dstIp` 同样只兼容完整单 IPv4 对。

服务条件支持 TCP/UDP 单目的端口、任意源端口，不支持取反。含 CIDR 或多个地址仍可是一条受管规则，不替换为完整变更数组；确实无法用受管字段表达的独立复杂规则才按设备实时合同走既有完整入口，不缩小规则范围。

受管预览把下例 `changes` 内的业务字段平铺给 `preview_single_acl_change`；有任务标题 `name` 或变更理由 `changeReason` 时作为独立字段传入。不传 `changes`、`stop`、`payload` 或 `match`。下例是**程序发给组合的原始预览请求**的形状，不是本地工具入参，也不是确认参数。

`ruleName`、`direction`、`positionMode`（`FIRST`/`LAST`）、`policyConfigKey` 是 Schema 的可选项，但 SOC 合同要求时须补齐。`ruleName` 对应规则的 `rule_name`，外层任务标题 `name` 不能代替规则名。合同允许规则名及末尾插入、不要求方向，且用户给出规则名并指定末尾而未指定方向时，如下用 `LAST`，不补 `direction` 或 `both`；合同要求方向时，用户明确给出方向并指定首位且合同支持，才按用户明确的方向和 `FIRST` 填写，不擅自改位置。配置不唯一时明确选择 `policyConfigKey`，不取首项。缺必填仅补问缺项，显式值不受支持或合同无法核实时停在参数准备，不进入 SOC 预览。

```json
{
  "stop": "preview",
  "changes": {
    "deviceId": "dev-example-selected",
    "sourceAddresses": ["192.0.2.0/24", "198.51.100.20"],
    "destinationAddresses": ["203.0.113.8/32"],
    "protocol": "tcp",
    "destinationPort": 443,
    "action": "permit",
    "enabled": "1",
    "bindingScope": "global",
    "ruleName": "example-allow-web",
    "positionMode": "LAST"
  }
}
```

`previewInput` 是上述原始请求，不是组合展开后的完整数组。按 [Skill 的受管单条流程](../SKILL.md#受管单条-acl程序草案和程序确认) 确认可下发时，同一助手消息的可见正文仅原样显示当次 `draftMarkdown`，紧接且只调用 `confirm_single_acl_dispatch`（`{}`）。模型不重填 `previewInput`、缺省字段、原指纹或 `riskAck`，不直调 `draft` / `apply`。本地能力未装载或合同不足时按 Skill 如实说明停点。

独立明确只存草稿、批量、原 `taskId` 及未升级部署中的旧合同按 [既有组合入口](../SKILL.md#独立请求既有组合入口) 办理。只有旧 Schema 确实提供 `aclAdd` 且全局、`FIRST`、方向等均符合本次意图时才用 `aclAdd`；该旧路径额外需要 `aclPreviewFingerprint`。无已公布的适用合同则停止，不为受管请求换入口。

## 完整组合输入

复杂规则先读取该设备、配置类型、操作及适用配置键对应的实时 input-fields；同一有效合同直接复用。payload 顶层键逐字采用 fieldName，类型、必填项和枚举以实时合同为准。

完整入口的 `changes` 是数组，元素是完整变更对象，不混入业务对象；`payload` 是对象。`deviceId` 只取选定且已核实支持本操作的设备真实标识，不能填源/目的服务器的 `assetId` 或 IP。所有策略字段都放在 `payload` 内，不与 `payload` 并列。

```json
{
  "stop": "preview",
  "changes": [
    {
      "deviceId": "dev-example-selected",
      "configKind": "ACL",
      "operation": "ADD",
      "payload": {
        "enabled": "1",
        "action": "permit",
        "binding_scope": "global",
        "direction": "inbound",
        "address_family": "ipv4",
        "position_mode": "FIRST",
        "match": {
          "source_addresses": [{"kind": "ip", "value": "172.16.2.3"}],
          "destination_addresses": [{"kind": "ip", "value": "172.16.3.2"}],
          "source_negated": false,
          "destination_negated": false,
          "services": [{
            "kind": "inline",
            "protocol": "tcp",
            "source_ports": [{"kind": "any"}],
            "destination_ports": [{"kind": "port", "value": 443}]
          }]
        }
      }
    }
  ]
}
```

## match 结构

| 字段 | 结构 |
| --- | --- |
| match | 对象，源、目的和服务条件均放在其中。 |
| source_addresses、destination_addresses | match 内非空地址对象数组。示例的单个地址用 `kind=ip`、`value=IP`；网段等地址条件按实时合同填写。`ipv4` 只用于 `payload.address_family`。 |
| source_negated、destination_negated | match 内显式布尔值，不放入地址元素。 |
| services | match 内非空 inline 对象数组，含 protocol、source_ports、destination_ports，协议取实时枚举。 |
| source_ports、destination_ports | 端口条件数组；任意端口为 kind=any，单端口为 kind=port、value=整数，范围 1 到 65535。 |

## 不允许的输入

| 非法写法 | 正确归属 |
| --- | --- |
| 把 `changes` 对象或数组、`payload` 对象转成 JSON 字符串 | 按实际 Schema 传原生对象或数组，去空格或截短字符串无效。 |
| 将业务对象混入 `changes` 完整数组 | 完整数组只含完整变更对象。 |
| 完整变更中 enabled、action、direction 等与 payload 并列 | 全部放在 payload 内。 |
| 只传 match，漏掉实时合同声明的其他必填字段 | 按当前 input-fields 完整准备，不通过预览猜字段。 |
| 在 payload 平铺 src_ip、dst_ip、port、addr_family | 地址和服务置于 match，字段名使用实时 fieldName。 |
| 在完整变更的 `payload.match` 内把地址写成字符串数组，或把 `ipv4` 当作地址元素的 `kind` | 使用地址对象数组；单个 IP 用 `kind=ip`，其他地址条件按实时合同填写。 |
| services 写成 kind=tcp、value=字符串端口的对象 | 使用 inline 对象数组，协议和端口分别填写。 |

SOC 在多个阶段都可能返回 601。仅在既有组合入口中，实时合同明确字段形状或枚举修正值且确认未写入时，才在原授权内修正一次；受管单条失败不自动重试，均不调用原始预览接口绕过组合。适配器尚未支持完整结构化条件、档案缺失或快照不完整、整批校验未完成都是业务停点，保留原文与 traceId、run_id 后停止，不换设备或改参数规避。
