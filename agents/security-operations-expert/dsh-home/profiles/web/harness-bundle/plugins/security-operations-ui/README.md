# 安全运营界面配置

界面源码为 `client.tsx`。平台按包内构建合同生成 `lib/client.js`，DSH 通过 `./client` 导出装载该产物。本目录的 `npm run build` 使用同一构建命令，`npm test` 会先构建再验证界面。

## 独立图标

在 [Profile 补丁](../../cordis.patch.yml) 的 `security-operations-ui.config.icons` 配置首页 `hero`、主智能体 `mainAgent`、按委派工具 ID 索引的 `childAgents` 和按卡片 ID 索引的 `employees`。各位置独立，失效时使用内置图标。地址支持 HTTP(S)、站点绝对路径或相对于实例页面的路径，不接受带凭据的 URL。

用户在「数字员工 → 编辑卡片」保存的头像仅在当前浏览器生效，优先于同 ID 默认配置。清空后恢复默认。修改补丁后刷新实例资产、重启并重新加载页面。

## 威胁事件卡片

NATS 负责通知，原生 MCP 的 `threat-compositions` 负责研判状态。同一事件 ID 合并展示，批量通知按事件拆分。未读数按卡片计算。首次查询建立基线，后续通知或状态变化更新卡片。原始通知记录保留。

核对接收人、订阅和身份时按[实例排故](../../../../../../troubleshooting.md#threat-notification-cards-empty)复测。独立包更换平台连接时在安装目录运行 `./dsh-dev configure`。
