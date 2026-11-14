# 主动漏洞扫描流程

适用于“进行漏洞扫描”“发起/新建漏洞扫描”“扫描某 IP 或网段”等主动扫描请求。动作固定为 `trigger-scan`，`routeKey=aisoc.emergency`。此流程优先于本 Skill 的其他通用说明。

“进行漏洞扫描”是新发起扫描，不是读取已有漏洞的巡检；不得加载 `security-inspection`，也不以漏洞巡检或深度巡检替代。

## 1. 动作合同

以下 operationId 与路径只用于辨认合同，实际调用按当前会话可见的工具或资源模板：

| 操作 | operationId | 路径 |
|---|---|---|
| 当前动作定义 | `get_resp_action_defs_by_action_key` | `GET /resp/action-defs/{actionKey}` |
| 当前执行候选 | `get_resp_actions_target_candidates` | `GET /resp/actions/{actionKey}/target-candidates` |
| 智能体执行 | `execute_resp_agent_actions` | `POST /resp/agent/actions/execute` |
| 按原请求查询 | `get_resp_agent_actions_executions` | `GET /resp/agent/actions/executions?requestId=...` |

当前合同为 `DEVICE_DISPATCH` / `SCAN` / `SCAN`+`TRIGGER`，业务必填 `targets`、`profileId`。核对当前定义的 `enabled`、`agentExecutable`、`inputSchema`；启用与可执行状态以真实字段为准，不沿用历史测试中的停用结论。

## 2. 扫描设备：唯一即用，多台才选

扫描设备是执行通道，不是被扫描目标。读取 `trigger-scan` 的候选后：

- 只有一个候选：直接使用，不弹面板；在交付里说明“扫描设备为某设备（某 IP）”即可。
- 多个候选：用主 Agent 原生 `ask_user_question` 单选，`multiSelect=false`，选项展示设备名称和 IP，内部绑定真实 `value`。
- 没有候选：说明“当前没有可用的扫描设备，本次未执行”，不虚构设备，不退回其他扫描通道。

不要求用户提供 deviceId，不把资产库当作扫描设备候选，也不为了“换一台试试”而更换扫描设备。

## 3. 扫描范围

扫描范围按本次请求单独确定。本次已明确给出的目标直接使用；未明确时才问一次，例如“要扫描哪个 IP 或网段？多个用英文逗号分隔。”

具体约束：

- 不继承上一个重启、封禁、巡检或排障任务的 IP。
- 不把扫描设备自身 IP、事件涉及资产或历史 `targets` 自动当成本次范围。
- 同一扫描已确认的范围，可在本次预览与后续授权执行之间复用；范围变更时重新确认。
- 提问被中止、取消或答复无效时停止，不调用准备、预览、建任务或执行。

## 4. 扫描模板

范围确认后，用原生 `ask_user_question` 问一次模板，`multiSelect=false`，只有两个选项：

- `使用基础模板 Basic Network Scan`
- `自己输入模板名称`

### 选项一：基础模板

**不需要读模板列表。** 直接执行，`params` 不传 `profileId`（或传空字符串），组合会按名称 `Basic Network Scan` 自动匹配默认模板。这是默认路径，不要因为没读列表就停顿。

这个默认匹配是**组合**的能力。原始 `execute_resp_agent_actions` 要求 `profileId` 必填，不要用原始接口尝试省略或传空值，那样只会得到 `缺少必填参数: profileId`，白跑一轮。基础模板一律走 `emergency_action` 组合的 `execute`。

### 选项二：自己输入

必须先读模板列表，再把名称映射成真实 ID：

- 调用 `get_admin_ingest_devices_scan_templates`，参数 `deviceId` 为所选扫描设备。该工具注册在 `ai-soc-ingest`，工具名形如 `mcp__ai-soc-ingest__get_admin_ingest_devices_scan_templates`；不要到 `ai-soc-master` 或其他分组找。
- 按用户给的名称在返回列表里匹配 `label`，取对应 `value` 作为 `profileId`。
- 名称匹配不到时，列出候选让用户重选；用户说的模板不在列表里时说明该模板不可用并停止，不改用相近模板。
- 列表读取失败时说明缺口并停止，不猜 ID。

### 禁止的取值

以下都不允许，提交后扫描器会返回 400：

- 模板名称、名称小写或连字符形式，例如 `basic-network-scan`、`Basic Network Scan`
- 从历史任务、历史执行记录或上次会话回执里抄来的 `profileId`
- 看起来像 UUID 的猜测值

### 用户一开始就指定了模板

按选项二处理，不再问一次。

模板名称面向用户，ID 只用于调用。

## 5. 直接执行，不单独预览

漏洞扫描是提交型动作：参数齐全就直接用 `execute`，不要先调 `preview` 让用户确认草案，也不要用 `create-task`。组合在 `execute` 内部本身会做设备可达与渲染校验，失败会在回执里体现，不需要调用方再单独走一遍。

参数缺项时先补问；范围与模板补齐后直接执行，不再机械要求二次确认。用户只咨询、只问能不能扫、或明确不执行时不调用执行接口。

`create-task` 虽然出现在组合的 stop 枚举里，但 AISOC 动作合同没有“仅创建、不启动”的独立入口，传入只会得到合同缺口。不要因为它出现在枚举里就使用它。

## 6. 执行与结果表述

调用 `execute_resp_agent_actions`，`actionKey=trigger-scan`，`params` 只放 `targets` 与 `profileId`，`target` 用所选扫描设备，`requestId` 为本次新请求的唯一幂等键。

回执里的 `scanStatus: SUBMITTED` 只表示扫描任务已创建并启动，不代表扫描完成，也不代表发现或未发现漏洞。交付时使用与源端 TCP 探测一致的无框两列表格，取值加粗，表格后只保留一句固定结语：

```markdown
漏洞扫描结果

| [字段](#scan-trigger-result) | 结果 |
| :--- | :--- |
| 扫描状态 | **✅ 已创建漏扫任务** |
| 扫描范围 | **<本次 targets>** |
| 扫描模板 | **<本次模板名称>** |
| 扫描设备 | **<设备名称>（<设备 IP>）** |
| 扫描任务号 | **<扫描器返回的任务号>** |
| 平台任务号 | **<平台执行任务号>** |

漏洞扫描动作执行成功（SUCCESS），扫描器已创建并启动扫描任务 <任务号>。
```

表头第一列保留 `[字段](#scan-trigger-result)` 锚点写法，分隔行用 `| :--- | :--- |`，去掉所有框线。结语固定为上面那句，只替换任务号；不追加执行过程、预览细节、能力范围或后续建议。

不得写“扫描完成”“扫描通过”“没有漏洞”。要看结果需另行查询扫描器上的任务状态，这不在本动作能力范围内。

## 7. 失败与恢复

| 现象 | 处理 |
|---|---|
| `fetch failed`、`依赖工具发现失败`、`阶段=discovery` | 瞬时故障，不是配置问题。用同一组参数原样重试一次组合；仍失败才如实报告。期间不换设备、不改用原始接口、不重新询问范围或模板 |
| `当前扫描模板不能唯一匹配` | 说明传进去的是模板名称而不是 ID。基础模板改用空值或不传 `profileId` 走组合的名称匹配；其他模板先读列表取真实 `value`。不要转而向用户索要模板 ID |
| `online` 不为 true | 说明设备未通过可达校验、本次未执行，不换设备重试，不说成需要额外授权 |
| `success=false` | 原样交付渲染失败原因与缺失字段，不改参数猜值 |
| 执行超时或回执未知 | 按原 `requestId` 查同次记录，不换键重发 |
| 执行后查不到记录 | 报告结果未知，保留已尝试路径，不重复执行 |
| 扫描器返回错误 | 原样交付错误码与信息 |

失败后不得自行扩大排查范围：不查 `dispatchable_devices` 换设备、不翻历史任务找 ID、不重新走一遍范围和模板询问。组合和参数都没变时，重试同一请求即可。

只有用户要求的“只建任务不启动”才涉及纯创建；若当前合同只有创建并启动，立即阻塞并说明这是外部 AISOC 合同缺口，不把提交说成已创建未启动的任务。

## 8. 边界

- 不把扫描当成漏洞修复或处置动作。
- 不因扫描结果为空而断言资产安全。
- 不扩大用户给定的扫描范围；用户给网段就按网段，不自行拆分或加目标。
- 同一请求的查询与恢复沿用原 `requestId`，新扫描请求才生成新键。
