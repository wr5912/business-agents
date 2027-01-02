# 安全运营智能体故障排查 FAQ

<a id="threat-notification-cards-empty"></a>

## 右侧「威胁事件通知」侧边栏没有消息卡片

保持侧边栏可见，在浏览器 Network 核对 `GET <实例路径>/api/security-operations/notifications`。门户 iframe 以实际请求路径为准。

| 响应 | 下一步 |
| --- | --- |
| 200，`items` 为空 | 核对接收人和近期投递。无人投递时允许为空。 |
| 200，有消息但缺少 `incidentId` 或 `incidentIds` | 打开「显示无事件 ID 消息」。若应生成卡片，核对发布方的 `incident_id` 或 `incident_ids`。已读卡片也可显示。 |
| 200，带事件 ID 仍无卡片 | 刷新后查看 Console，核对实际装载的 `security-operations-ui` 客户端与固定来源。 |
| 503，`notifications unavailable` | 在实例日志查找 `security-operations-ui notification storage failed` 或 `security-operations-ui notifications unavailable`，检查持久存储。 |
| 401、403、404 或登录页 | 用同一授权身份对照实例和门户的响应、重定向。仅门户失败时排查会话和代理路径。实例也返回 404 时检查插件和路由装载。 |

### HTTP 200 且列表为空时查哪里

1. 核对实例登录方式。托管实例由平台运维通过 `hep platform status --json` 确认实际 `dataRoot` 和接入配置。独立部署及明确免登录的实例按 `SECURITY_NOTIFICATIONS_USER_NAME` 选接收人，未设置或留空时为 `admin`。需要登录的实例按可信的登录用户 ID 筛选。请发布方确认 `user_names` 包含该接收人。固定来源需核对实际装载的提交。
2. 核对实例配置的 `SECURITY_NOTIFICATIONS_NATS_URL` 和 `SECURITY_NOTIFICATIONS_SUBJECTS`。默认主题为 `notify.ws.incident`，现场以实际发布和订阅配置为准。检查实例所在网络能否连接配置的 NATS 地址，在实例日志中查找 `security notifications NATS URL invalid`、`security notifications NATS connection error` 和 `security notifications NATS error`。请发布方核实近期正常投递的时间、主题、`type`、`user_names` 和事件 ID。实例使用实时订阅，连接恢复后以新投递或实例已有持久记录复测。
3. 由运维按[业务环境合同](../../contract/environment-contract.v1.md)更新配置。托管实例先预览再重载，独立部署在安装目录执行 `./dsh-dev up --replace`，随后核对生效环境和源码版本。

见本智能体的[配置模板](deployment.env.example)和[插件映射](dsh-home/profiles/web/harness-bundle/cordis.patch.yml)。

### 复测

1. 用同一访问入口和预期接收人的身份重新打开侧边栏。检查 `GET` 返回 HTTP 200，`items` 包含该接收人已有的消息或后续正常投递的消息。涉及门户时同时核对平台入口与门户内的实际请求。
2. 关闭「显示无事件 ID 消息」，确认带事件 ID 的卡片可见。需要检查普通通知时打开该开关。记录实例、时间、实际装载版本及接口和页面结果。真实验收使用已有消息或正常投递，详见 [侧边栏通知验收](evaluation.md#侧边栏通知验收)。
