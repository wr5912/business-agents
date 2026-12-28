# 原生方案工作台

该包把业务 Agent 的静态 HTML 验收基线作为 React/Client Slot 内的原生 DSH Web 页面显示，不使用 iframe，也不替换 DSH 应用根节点。

- 入口：`lib/client.js`
- 宿主：`lib/index.js`（仅提供可装载 Host 入口）
- 挂载位置：`shell.overlay`
- 固定模板：`dsh/workspace/references/ui-baseline/方案文档生成工具-静态验收原型.html`
- 生成：`python3.10 tools/build-native-workbench.py`
- 校验：`node tools/verify-client.mjs`
- 首帧先显示“项目工作区状态读取中”；读取到真实项目产物后切换为 `stateMode=live`，没有产物才显示 `fixture/待验证`，不把静态指标当作真实结果。
- 页面事件通过 `window.dsh.emit` 和同源 Host 路由发送小型 `view.change`、`evidence.select`、`ai.optimize`、`review.submit` 和 `download.request` 事件；Host 将事件追加到项目工作副本的 `.ai-proposal-workbench/events.jsonl`，并用原子写入更新 `state.json`。事件持久化只证明工作台观测已落盘，不等于 Agent follow-up、需求编译、业务写入或导出成功。
- Host 提供同源只读状态路由 `/plugins/ai-proposal-workbench/state`：递归读取 `/work/project` 中的版本化 Markdown、JSONL、CSV 和 YAML 产物，返回 `stateMode=live`、源文件、SHA-256、完整要求/证据/评审发现和证据缺口；没有项目产物时降级为 `fixture`。该路由不执行发布、不写入业务材料。
- Host 事件路由 `/plugins/ai-proposal-workbench/event` 只接受白名单小 payload；响应中的 `persisted=true` 仅表示事件和状态摘要已写入工作副本。Host 导出路由 `/plugins/ai-proposal-workbench/export?format=markdown|docx|pdf` 返回绑定来源 SHA-256 的真实产物；发布门禁仍单独阻断 `review.submit`，不把导出成功当作发布批准。
