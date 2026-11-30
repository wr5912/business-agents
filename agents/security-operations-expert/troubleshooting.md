# 安全运营智能体故障排查 FAQ

<a id="threat-notification-cards-empty"></a>

## 右侧「威胁事件通知」侧边栏没有消息卡片

打开浏览器开发者工具的 Network，保持侧边栏可见，找到 `GET <实例路径>/api/security-operations/notifications`，记录状态码和响应体。门户 iframe 内使用实际发出的实例请求路径。示例请求路径为 `/agents/security-operations-expert/instances/lp-1130/api/security-operations/notifications`。

| 观察到的结果 | 定位与修复 |
| --- | --- |
| HTTP 200，`items` 有消息，但没有可用的 `incidentId` 或 `incidentIds` | 打开侧边栏「显示无事件 ID 消息」。能显示说明这些通知已送达。如果本应生成威胁事件卡片，请发布方核对消息中的 `incident_id` 或 `incident_ids`。`unreadCount` 为 0 时仍可显示已读卡片。 |
| HTTP 200，`items` 有带事件 ID 的消息，但卡片仍为空 | 刷新实例页面，检查浏览器 Console 的异常和正在加载的 `security-operations-ui` 客户端版本。对照实例实际装载的业务来源和同一版本的插件源码。 |
| HTTP 200，`items` 为空 | 先核对当前访问方式和通知接收人，再核对 NATS 订阅及近期投递。当前接收人没有收到消息时，空列表是正常结果。 |
| HTTP 503，正文含 `notifications unavailable` | 查实例日志中的 `security-operations-ui notification storage failed` 或 `security-operations-ui notifications unavailable`，按报错修复实例持久存储后再试。 |
| HTTP 401、403、404 或返回登录页 HTML | 记录实际响应和重定向。用有权限的会话分别检查平台实例入口与门户入口。仅门户失败时检查会话及代理路径。实例入口也返回 404 时，核对 `security-operations-ui` 插件及通知路由是否已装载。 |

### HTTP 200 且列表为空时查哪里

1. 核对访问方式。平台访问配置位于 `hep-lab/manager-workspace/harness-engineering-platform-data/config/business-access.json`。独立部署及明确免登录的实例按 `SECURITY_NOTIFICATIONS_USER_NAME` 选接收人，未设置或留空时为 `admin`。需要登录的实例按可信的登录用户 ID 筛选。请发布方确认消息的 `user_names` 数组包含该接收人，名称须完全匹配。旧版本存在免登录实例误用网关共享身份而看不到已保存消息的问题。若实例装载的版本缺少修复提交 `85e7ed2` 中的接收人选择逻辑，升级到包含该修复的业务版本。固定来源的实例需选择新版本重新创建，重载旧固定来源仍会使用原版本。
2. 核对实例配置的 `SECURITY_NOTIFICATIONS_NATS_URL` 和 `SECURITY_NOTIFICATIONS_SUBJECTS`。默认主题为 `notify.ws.incident`，现场以实际发布和订阅配置为准。检查实例所在网络能否连接配置的 NATS 地址，在实例日志中查找 `security notifications NATS URL invalid`、`security notifications NATS connection error` 和 `security notifications NATS error`。请发布方核实近期正常投递的时间、主题、`type`、`user_names` 和事件 ID。实例使用实时订阅，连接恢复后以新投递或实例已有持久记录复测。
3. 修改实际生效的配置。平台托管实例通过 `hep-lab/manager-workspace/harness-engineering-platform-data/config/deployment.yaml` 的 `runtimeEnvironment` 设置变量，该配置作用于采用此部署配置的实例。独立部署在安装目录的 `config/deployment.env` 设置，执行 `./standalone_agent_launcher restart` 并核对启动结果。平台侧按实例管理入口预览并重载目标实例，再核对实例实际环境和源码版本。

变量的默认值和填写说明见 [deployment.env.example](dsh/workspace/deployment.env.example)，完整路径为 `hep-lab/manager-workspace/business-agents/agents/security-operations-expert/dsh/workspace/deployment.env.example`。插件装载和配置映射见 [security-operations-expert.patch.yml](dsh/managed/security-operations-expert.patch.yml)，完整路径为 `hep-lab/manager-workspace/business-agents/agents/security-operations-expert/dsh/managed/security-operations-expert.patch.yml`。

### 复测

1. 用同一访问入口和预期接收人的身份重新打开侧边栏。检查 `GET` 返回 HTTP 200，`items` 包含该接收人已有的消息或后续正常投递的消息。涉及门户时同时核对平台入口与门户内的实际请求。
2. 关闭「显示无事件 ID 消息」，确认带事件 ID 的卡片可见。需要检查普通通知时打开该开关。记录实例、时间、实际装载版本及接口和页面结果。真实验收使用已有消息或正常投递，详见 [侧边栏通知验收](evaluation.md#侧边栏通知验收)。
