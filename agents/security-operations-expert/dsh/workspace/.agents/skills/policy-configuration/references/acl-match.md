# SOC ACL match 合同

先读取目标设备、配置类型和操作对应的实时 `input-fields` 和可用枚举。顶层键名逐字采用 `fieldName`，类型、必填项和枚举以实时合同为准。下面的 ACL ADD 示例来自已验证的成功请求，可选字段按实时合同或用户明确提供的值填写，不能照搬示例中的值当默认值。

| 字段 | 结构 |
| --- | --- |
| `match` | 对象，源、目的和服务条件均放在其中。 |
| `match.source_addresses`、`match.destination_addresses` | 非空数组，每个地址为 `{"kind":"ip","value":"IP"}`。地址枚举为 `ip`，`ipv4` 用于顶层的 `address_family`。 |
| `match.source_negated`、`match.destination_negated` | 显式布尔值，分别表示源地址和目的地址是否取反。 |
| `match.services` | 非空数组，每个 inline 服务带 `kind:"inline"`、`protocol`、`source_ports`、`destination_ports`。协议使用实时枚举，例如 `tcp`。 |
| `source_ports`、`destination_ports` | 两者均为端口条件数组。任意端口用 `{"kind":"any"}`，单端口用 `{"kind":"port","value":443}`，端口值是数字。 |

## ACL ADD 示例

```json
{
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
```

## SOC 会拒绝的写法

| 非法写法 | 对应字段 |
| --- | --- |
| 在 payload 顶层平铺 `src_ip`、`dst_ip`、`port` | 地址和服务条件统一置于 `match` 对象。 |
| 地址数组写成 `["172.16.2.3"]` | 每个地址元素使用带 `kind` 和 `value` 的对象。 |
| 地址元素写成 `{"kind":"ipv4","value":"172.16.2.3"}` | 地址元素的 `kind` 填 `ip`。 |
| `services` 写成 `{"kind":"tcp","value":"443"}` | `services` 填 inline 对象数组，协议和端口分别设置。 |

SOC 在多个阶段都可能返回 601。按当前合同确认是字段形状或枚举错误后才可在原授权内修正一次。“当前分析和下发适配器尚未支持该 ACL 的完整结构化条件”以及“首条规则缺少受支持的档案声明或当前完整配置与运行快照”需要 SOC 侧处理。遇到这两种回执保留原文与已返回的 `traceId`、`run_id` 后停止。
