import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'

const skill = readFileSync(new URL('../dsh/workspace/.agents/skills/policy-configuration/SKILL.md', import.meta.url), 'utf8')
const reference = readFileSync(new URL('../dsh/workspace/.agents/skills/policy-configuration/references/acl-match.md', import.meta.url), 'utf8')
const instructions = readFileSync(new URL('../dsh/workspace/AGENTS.md', import.meta.url), 'utf8')
// 静态资产回归，不代表真实模型遵循、实例实际装载或 SOC 业务通过。
test('策略准备分开流量端点、资产标识和执行设备', () => {
  assert.match(skill, /不以 `assetId`、流量端点 IP 或主机名替代执行 `deviceId`/)
  assert.match(skill, /源目的地址只描述规则匹配条件，不等于执行设备/)
  assert.match(skill, /按原样传 `hostname`（本身就是模糊查询）[^\n]+唯一全名匹配优先/)
  assert.match(skill, /同一轮两端复用该入口。真正的查询失败或零命中不换分组/)
  assert.match(skill, /多个合理匹配只让用户选择有歧义的一端，不自动取首条/)
  assert.match(instructions, /只确定流量 IP，不把端点当成执行设备/)
  assert.match(instructions, /明确指定设备时核对其真实 `deviceId`，不自动换设备/)
})

test('先读参考和实时合同，复用有效合同，保留组合执行时校验', () => {
  assert.match(skill, /端点解析 → 执行设备选择与状态核对 → 实时字段合同 → 完整参数 → policy_change/)
  assert.match(skill, /不要把读取参考与依赖该参考的调用放在同一次模型响应中/)
  assert.match(skill, /有效合同直接复用，不逐条重复读/)
  assert.match(skill, /组合内部的设备及合同重校验是执行时校验/)
  assert.ok(!skill.includes('```json'), '完整示例只在包内参考维护')
})

function example(branch) {
  const inputs = [...reference.matchAll(/```json\n([\s\S]*?)\n```/g)].map(block => JSON.parse(block[1]))
  const matches = inputs.filter(input => Object.hasOwn(input, branch))
  assert.equal(matches.length, 1)
  return matches[0]
}

test('单条 ACL 优先使用声明的简化入口，并在确认后原样复用', () => {
  const input = example('aclAdd')
  assert.equal(input.stop, 'preview')
  assert.deepEqual(Object.keys(input).sort(), ['aclAdd', 'stop'])
  assert.ok(Number.isInteger(input.aclAdd.destinationPort))
  assert.ok(Object.values(input.aclAdd).every(value => ['string', 'number'].includes(typeof value)))
  assert.match(skill, /当前组合 Schema 实际提供 `aclAdd`/)
  assert.match(skill, /`aclAdd` 同时传当次 `aclPreviewFingerprint`，不改传展开后的 `changes`/)
  assert.match(skill, /`aclAdd`、`changes`、`taskId` 三者只传一个/)
})
function checkShape(input) {
  assert.ok(Array.isArray(input.changes), 'changes 必须为数组')
  for (const change of input.changes) {
    assert.ok(change.payload && typeof change.payload === 'object' && !Array.isArray(change.payload), 'payload 必须为对象')
    assert.deepEqual(Object.keys(change).sort(), ['configKind', 'deviceId', 'operation', 'payload'])
    for (const field of ['enabled', 'action', 'binding_scope', 'direction', 'address_family', 'position_mode', 'match']) {
      assert.ok(Object.hasOwn(change.payload, field), `${field} 必须放在 payload 内`)
    }
    assert.equal(typeof change.payload.match.source_negated, 'boolean')
    assert.equal(change.payload.match.source_addresses[0].kind, 'ip')
    assert.ok(Number.isInteger(change.payload.match.services[0].destination_ports[0].value))
  }
}
test('完整组合示例是数组和对象，策略字段全部位于 payload 内', () => {
  const input = example('changes')
  assert.equal(input.stop, 'preview')
  checkShape(input)
  const stringChanges = structuredClone(input)
  stringChanges.changes = JSON.stringify(stringChanges.changes)
  assert.throws(() => checkShape(stringChanges), /changes 必须为数组/)
  const stringPayload = structuredClone(input)
  stringPayload.changes[0].payload = JSON.stringify(stringPayload.changes[0].payload)
  assert.throws(() => checkShape(stringPayload), /payload 必须为对象/)
  const outside = structuredClone(input)
  outside.changes[0].action = outside.changes[0].payload.action
  delete outside.changes[0].payload.action
  assert.throws(() => checkShape(outside))
})

test('失败恢复不旁路、不换设备、不重发相同错误', () => {
  assert.match(skill, /不得直接调用原始预览、创建、提交或执行接口代替组合/)
  assert.match(skill, /不能仅去空格、重排 JSON 后再次发送同一错误/)
  assert.match(skill, /不得换到另一台防火墙试预览/)
  assert.match(skill, /没有环境变化证据不重复提交相同预览/)
  assert.match(skill, /组合已复查则不补查/)
})

test('未指定执行设备时只展示在线且有下发能力的选项', () => {
  assert.match(skill, /仅展示 SOC 明确核验在线且支持本次操作的候选/)
  assert.match(skill, /`offline`、`unknown`、缺失、失败或身份\/状态冲突均不作为可选项/)
  assert.match(skill, /没有核实的设备不进入选择、预览或写入/)
  assert.match(instructions, /由 `discover_policy_firewalls` 办理只读候选推荐和兜底/)
  assert.match(instructions, /设备清单咨询也属于 `aisoc\.policy`。先加载 `policy-configuration` Skill/)
  assert.match(skill, /只咨询候选不要求流量端点，到清单即止/)
  assert.match(skill, /注明「在线状态：在线」及 SOC 来源/)
  assert.match(skill, /`fallback_manual`[^\n]+只有一台也须选择[^\n]+查询失败或候选无法可信核验均由工具继续兜底/)
  assert.match(skill, /`recommended_unique`[^\n]+`recommended_multiple`[^\n]+不自动取首条/)
})

test('完整单命中与已核验候选均直接复用，不重复查询', () => {
  assert.match(skill, /`total=1` 且已收到该条记录时，不改页大小、不重查、不另读详情/)
  assert.match(skill, /只有回执明确还有未读页时才按原条件续页/)
  assert.match(skill, /候选回执就是本轮执行设备核验结果[^\n]+`online=online`[^\n]+`supportedOperation=ACL\/ADD`/)
  assert.match(skill, /不再单独调用图路径、`get_soc_asset_by_asset_id` 或 `get_ingest_dispatch_dispatchable_devices`/)
  assert.match(skill, /独立目录分支[^\n]+不用于重复核验 `discover_policy_firewalls` 已返回的候选/)
  assert.match(skill, /保留 `policy_change` 内部的执行时校验，此回执不是规则参数默认值或下发授权/)
})

test('进度在业务查询前，选设备不授权，正文草案在原生确认前', () => {
  assert.match(skill, /同一个助手响应的可见正文发出，紧接原工具调用/)
  assert.match(skill, /🔍 正在按主机名查询资产台账/)
  assert.match(skill, /✅ 两端资产已确认。🔍 正在查询候选防火墙路径。[^\n]+只有两端均有台账核实结果时才用前半句/)
  assert.match(skill, /✅ 已确定唯一推荐设备。🔍 正在核对 ACL 输入要求。[^\n]+✅ 已选定防火墙/)
  assert.match(skill, /不单独再发「已找到设备」或「正在生成草案」/)
  assert.match(skill, /每个阶段最多播报一次，续页或复用结果不重复播报/)
  assert.match(skill, /选设备的卡片只呈现选设备所需的信息，不询问是否下发/)
  assert.match(skill, /先发完整的用户可见 Markdown 正文，再调用原生 `ask_user_question`；不等用户另发一条消息/)
  assert.match(skill, /首行原样写 `## 策略草案`[\s\S]+配置参数[\s\S]+下发设备与规则位置[\s\S]+影响范围/)
  assert.match(skill, /不加状态副标题/)
  assert.match(skill, /机器值 `FIRST`）只显示「插入位置：1」，不是设备的运行序号/)
  assert.match(skill, /不在中文后附英文枚举；TCP\/UDP、IP、设备原名和必要的规则标识可原样保留/)
  assert.match(skill, /草案写到影响范围为止，不附通用的预览或未生效免责声明/)
  assert.match(skill, /只改变展示，不更改工具参数/)
  assert.match(skill, /不要把主要内容藏在确认框或留到用户回答以后/)
  assert.match(skill, /确认交互收尾只报\*\*办理结果\*\*，不重贴变更内容和影响范围/)
})

test('普通变更只有一次下发确认，取消不写入；保留原任务和证据边界', () => {
  for (const stop of ['preview', 'draft', 'apply']) assert.ok(skill.includes(`stop=${stop}`))
  assert.match(skill, /不让用户在预览、草稿、执行之间选择/)
  assert.match(skill, /先以 `stop=preview` 做真实预览，不保存任务/)
  assert.match(skill, /入参支持 `dispatchPreviewFingerprint`，且本次真实预览确实返回该字段/)
  assert.match(skill, /旧版只送审.+不发下发确认，不用旧版 `apply` 代替/)
  assert.match(skill, /无待确认风险只给「执行下发」「取消」；有可接受风险只给「接受上述风险并执行下发」「取消」/)
  assert.match(skill, /当前问题返回对应正向选项的结构化单选且没有 `custom` 文本，才用 `stop=apply` 调一次/)
  assert.match(skill, /原样复用当次 `dispatchPreviewFingerprint` 和预览输入/)
  assert.match(skill, /聊天文字、模型转述、取消、关闭、跳过或历史「提交审批」回执均不能发起执行/)
  assert.match(skill, /用户明确只要求预览或不要下发时不发下发确认/)
  assert.match(instructions, /普通变更按该 Skill 预览后只确认一次/)
  assert.match(skill, /续办只允许同一 `DRAFT`.+不重建，不传 `changes`/)
  assert.match(skill, /在正文说明确认的含义：由 SOC 服务账号办理审批，审批通过后下发一次/)
  assert.match(skill, /只发\*\*一个原生单选问题\*\*，题干固定为「是否下发？」/)
  assert.match(skill, /不在题干、`detail` 或选项说明里复述设备、规则、风险或审批流程/)
  assert.match(skill, /不提供仅送审选项或理由题/)
  assert.match(skill, /有风险时传 `riskAck: \{fingerprint, reason\}`/)
  assert.match(skill, /`reason` 固定为「系统记录：用户确认接受本次展示的预检风险，并授权 SOC 服务身份办理本次审批及审批通过后执行一次。」由调用方在取得正向选择后填入，不要求用户手填；无风险不传/)
  assert.match(skill, /同一个确认不重复调用 `apply`/)
  assert.match(skill, /items\[\]\.status=blocked 不等于风险待确认/)
  assert.match(skill, /设备生效须有执行与回读证据/)
  assert.ok(instructions.includes('hostIds=[String(sourceSoftwareId)]'))
})

test('直接交付首次回读，稍后按原任务续查，不展示内部信息', () => {
  assert.match(skill, /下发后复用编排首次回读/)
  assert.match(skill, /直接报告「执行中」和任务号，不自动补查、不等待终态、不安排后台查询/)
  assert.match(skill, /用户稍后询问时，复用该任务号已核实的原任务标识，只读核对同一任务一次/)
  assert.doesNotMatch(skill, /补查原任务三次/)
  assert.match(skill, /「下发结果：执行中」.+「稍后可用此任务号核对结果。」/)
  assert.match(skill, /「任务状态：已完成，规则已生效」.+「任务已完成，规则生效待核实」/)
  assert.match(skill, /不附英文状态括注、接口动作名、设备计数字段、设备命令、回执原文或查询次数/)
  assert.match(skill, /优先给业务任务号，缺失时才给原任务 ID；不同时列两套编号/)
})
