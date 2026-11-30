# SOC ACL match 合同

先确定执行设备。以下示例只说明形状，不提供默认业务决定；设备、地址、动作、方向、作用域、启用状态和插入位置必须符合本次意图及实时合同，不能照搬占位值。

## 单条 ACL 新增：简化输入

当前组合 Schema 提供 `aclAdd`，且规则符合单源、单目的 IPv4、任意源端口、TCP/UDP 单目的端口、不取反、全局、FIRST 时，使用该对象。组合读取所选设备的实时配置和字段合同并生成完整结构。预览确认后按本 Skill 原样带回同一 `aclAdd`、`aclPreviewFingerprint` 和 `dispatchPreviewFingerprint`，不让模型重写渲染结构；另有风险时仍按 Skill 传 `riskAck`。

```json
{
  "stop": "preview",
  "aclAdd": {
    "deviceId": "dev-example-selected",
    "sourceIp": "192.0.2.1",
    "destinationIp": "192.0.2.2",
    "protocol": "tcp",
    "destinationPort": 443,
    "enabled": "1",
    "action": "permit",
    "bindingScope": "global",
    "direction": "inbound",
    "positionMode": "FIRST"
  }
}
```

## 完整组合输入

复杂规则先读取该设备、配置类型、操作及适用配置键对应的实时 input-fields；同一有效合同直接复用。payload 顶层键逐字采用 fieldName，类型、必填项和枚举以实时合同为准。

changes 是数组，不是包含 JSON 的字符串；payload 是对象。deviceId 只取可下发能力目录中选定设备的真实标识，不能填源/目的服务器的 assetId 或 IP。所有策略字段都放在 payload 内，不与 payload 并列。示例 deviceId 是占位符，不能直接发送。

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
| source_addresses、destination_addresses | match 内非空对象数组，地址为 kind=ip、value=IP；ipv4 只用于 payload.address_family。 |
| source_negated、destination_negated | match 内显式布尔值，不放入地址元素。 |
| services | match 内非空 inline 对象数组，含 protocol、source_ports、destination_ports，协议取实时枚举。 |
| source_ports、destination_ports | 端口条件数组；任意端口为 kind=any，单端口为 kind=port、value=整数，范围 1 到 65535。 |

## 不允许的输入

| 非法写法 | 正确归属 |
| --- | --- |
| changes 为带引号的 JSON 文本，或 payload 为字符串 | changes 必须是数组，payload 必须是对象，去空格或截短字符串无效。 |
| enabled、action、direction 等与 payload 并列 | 全部放在 payload 内。 |
| 只传 match，漏掉实时合同声明的其他必填字段 | 按当前 input-fields 完整准备，不通过预览猜字段。 |
| 在 payload 平铺 src_ip、dst_ip、port、addr_family | 地址和服务置于 match，字段名使用实时 fieldName。 |
| 地址写成字符串数组，或地址 kind=ipv4 | 地址使用 kind=ip 的对象数组。 |
| services 写成 kind=tcp、value=字符串端口的对象 | 使用 inline 对象数组，协议和端口分别填写。 |

SOC 在多个阶段都可能返回 601。只有实时合同明确字段形状或枚举修正值且确认未写入时，才能在原授权内修正一次；不调用原始预览接口绕过组合。适配器尚未支持完整结构化条件、档案缺失或快照不完整、整批校验未完成都是业务停点，保留原文与 traceId、run_id 后停止，不换设备或改参数规避。
