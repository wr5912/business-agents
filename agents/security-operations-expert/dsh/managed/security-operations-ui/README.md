# 安全运营界面配置

源文件为 `client.tsx`；提交界面修改时在本目录执行 `npm run build`，同时保存生成的 `client.js`。运行时只加载生成文件。构建依赖放在资产目录之外，避免随 Harness 分发。

## 独立图标

在 `../security-operations-expert.patch.yml` 中的 `security-operations-ui.config.icons` 分别设置图片地址：

```yaml
icons:
  hero: https://example.org/icons/brand.png
  mainAgent: https://example.org/icons/main.png
  childAgents:
    delegate_threat_analysis: https://example.org/icons/threat.png
    delegate_fault_analysis: https://example.org/icons/fault.png
    delegate_response_planning: https://example.org/icons/response.png
  employees:
    threat-analysis: https://example.org/icons/employee-threat.png
    fault-diagnosis: https://example.org/icons/employee-fault.png
```

`hero` 对应首页标题旁图标，`mainAgent` 对应运行概览主智能体，各子智能体以委派工具 ID 匹配，各数字员工以卡片 ID 匹配。不同位置互不继承；未配置、地址无效或加载失败时使用内置 `live-chatbot.gif`。配置地址支持 HTTP(S)、站点绝对路径及相对路径；相对路径以实例页面 URL 为基准，插件不会自动托管图片。禁止携带用户名或密码的 URL。

“数字员工 → 编辑卡片”也可单独填写每张卡片的头像地址，包括新增卡片。该设置保存在当前浏览器，优先于上面的同 ID 默认配置；清空后恢复默认配置。Patch 配置修改后需通过维护工具刷新实例资产并重启，浏览器重新加载后生效。`api/security-operations/ui-config` 仅返回图标配置，不暴露其他运行配置。

## 威胁事件卡片

通知由 `security-operations-expert.patch.yml` 的 `nats` 配置订阅。`dsh/workspace/deployment.env.example` 提供通知配置模板；独立包在 `config/deployment.env` 设置 `SECURITY_NOTIFICATIONS_NATS_URL`、`SECURITY_NOTIFICATIONS_SUBJECTS`（逗号分隔多个主题）和 `SECURITY_NOTIFICATIONS_USER_NAME`，随后执行 `./standalone_agent_launcher restart`。接收用户默认 `admin`，留空也使用默认值，须与消息中的 `userNames` 一致；该设置用于免登录实例，需要登录时仍按当前登录用户筛选。通知订阅和研判状态读取使用不同协议：前者连接 NATS，后者使用原生 MCP 连接 `threat-analysis-runtime`。导出时该 MCP 分组绑定当前平台地址；现场更换平台可通过 `./standalone_agent_launcher configure` 修改连接，无需内置组合执行器。

同一威胁事件只显示一张卡片，以事件 ID 作为稳定标识；活动、状态、研判完成通知合并到原卡片，批量通知拆分到各事件。最新通知优先，缺失的事件名称、描述和链接从历史单事件通知补充。消息总数和未读数按合并后的卡片计算。原始通知记录保留，不因显示合并而删除。

收到新通知，或对账发现研判状态、结论、证据版本等实际变化时，更新原卡片并按更新时间移到前面，保持展开状态。首次查询只建立状态基线；轮询时间变化、重复读取和临时查询失败不会改变排序。状态摘要及更新时间使用独立的原生存储域保存，刷新页面或重启后保留。每个事件独立已读，新更新重新标为未读；已读请求带显示时的更新时间，延迟返回不会抹掉新更新的未读标记。

点击通知行展开详情，再点收起；不再显示单独的研判按钮。每次从收起切换到展开时先查询权威研判状态，仅确认从未研判的事件才追加草稿，例如：

```text
请研判以下威胁事件：INC-20261114-000029（异常登录）
事件描述：同一账号在异地频繁登录。
```

名称、描述仅在事件资源实际提供时出现。通知标题、通知摘要、失败原因不会被拼成事件描述。输入保留用户已有草稿，不自动发送；草稿中已有同一事件 ID 时不重复填写。成功填写后三秒内重复展开同一事件不再填写；清空草稿且超过三秒后重新展开可以再次填写。收起或组件卸载后返回的查询不填写草稿。

研判中、已研判、失败、证据更新待复核、未知或查询失败时均只展开详情。详情展示状态、既有结论、证据版本、研判编号、时间及可用报告。`STALE` 保留上次结果并说明需复核。通知已读状态与研判状态分别维护。

通知采用「白底彩签」：卡片统一使用宿主表面（浅色为白底）和中性边线，颜色只标在状态或结论上。待研判用实心蓝签；研判中用青签、待复核用紫签、研判失败用红色描边签、状态待确认用灰签。已研判先显示结论彩签，再注明「已研判」：真实告警、攻击、恶意用红签，可疑、疑似用琥珀签，误报、正常行为用绿签，不确定或缺少结论用灰签。`TRUE_POSITIVE` 只译为「真实告警」，不推断为攻击；不能识别的结论显示「结论待确认」。

未读通知在标题旁显示蓝点和「未读」，并加粗标题。阅读提示消失时，原研判标签不变。待复核保留「结论」和详情内的证据变化说明；研判中或失败时的既有结果标为「上次结论」。各事件分别显示状态、结论与 ID，查询失败仍显示「更新暂不可用」。

只读接口 `POST api/security-operations/incidents/state` 接受 `incidentIds`（1–50 项）和可选布尔值 `refresh`。服务端核对当前可信用户的可见通知，再经既有 MCP 分组的资源接口读取；没有可见权限的批次整体拒绝，不发现或调用业务工具。缓存按用户、实例绑定、分组和分组 URL 隔离，最多四个并发查询；相同请求合并。每次资源读取有独立的 15 秒超时，连接发现和排队不会消耗后续读取的等待时间；查询失败保留上次结果并禁止填写草稿。

可见页面每五秒对账，重新显示页面、展开卡片及通知失效信号均更新状态；轮询和通知不会填写输入框。展开卡片时显示查询进度，临时查询失败会在本次展开中自动重试一次；查询期间跳过同一事件的后台轮询，避免有效的点击结果被刷新请求覆盖。重试期间收起、切换卡片或卸载面板后均不再填写。相同 NATS 负载再次到达仍使状态失效，较低状态版本不会覆盖较新结果。独立实例或业务 Runtime 明确免登录时使用配置的通知接收用户；需要登录或访问模式未知时必须有可信的当前身份，不降级到该用户。

## 首页布局

隐藏首页 workspace/preset 选择行。首页顶部使用可滚动内容布局，标题不收缩；长草稿在输入框内部滚动，高度上限为 `min(32dvh, 260px)`，不会把标题挤出顶部。兼容 DSH 的模块类名前缀变化，不依赖现场编译后的 `.dL2t6a` / `.anMgfq` 哈希。
