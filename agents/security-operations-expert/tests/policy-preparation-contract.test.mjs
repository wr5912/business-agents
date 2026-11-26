import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'

const skill = readFileSync(new URL('../dsh/workspace/.agents/skills/policy-configuration/SKILL.md', import.meta.url), 'utf8')
const reference = readFileSync(new URL('../dsh/workspace/.agents/skills/policy-configuration/references/acl-match.md', import.meta.url), 'utf8')
const instructions = readFileSync(new URL('../dsh/workspace/AGENTS.md', import.meta.url), 'utf8')
// 静态资产回归，不代表真实模型遵循、实例实际装载或 SOC 业务通过。
test('策略准备分开流量端点、资产标识和执行设备', () => {
  assert.match(skill, /assetId 不是 deviceId/)
  assert.match(skill, /源和目的只描述规则匹配的流量/)
  assert.match(skill, /多个在线候选全部展示并让用户选择/)
  assert.match(instructions, /源目的资产解析只确定流量 IP，不确定执行设备/)
  assert.match(instructions, /只有明确指定执行设备时/)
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
  assert.match(skill, /复用同一份 `aclAdd` 和当次 `aclPreviewFingerprint`，不抄写展开后的 `changes`/)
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
  assert.match(skill, /正文候选表、推荐和 `ask_user_question` 选项只收录 SOC 明确返回 `online=online`/)
  assert.match(skill, /`offline`、`unknown`、缺失、查询失败或身份\/状态冲突均不得进入可选清单/)
  assert.match(skill, /没有已核实的在线候选就停止/)
  assert.match(instructions, /AISOC 策略的执行设备候选以 `policy-configuration` Skill 的在线筛选为准/)
  assert.match(instructions, /设备清单咨询也属于 `aisoc\.policy`。先加载 `policy-configuration` Skill/)
  assert.match(skill, /只咨询候选或能力也必须完成上述在线核验/)
  assert.match(skill, /逐台明确展示「在线状态：在线」/)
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
  assert.match(skill, /只问一次「是否下发？」/)
  assert.match(skill, /不在题干、`detail` 或选项说明里复述设备、规则、风险或审批流程/)
  assert.match(skill, /取得对应本次预览的有效确认后，才用 `stop=apply`/)
  assert.match(skill, /完整入口复用同一设备和同一批完整 changes/)
  assert.match(skill, /取消、关闭、跳过、自由输入未作有效选择、工具不可用或回执不明，一律不写入/)
  assert.match(skill, /用户明确只要求预览或不要下发时，只按授权办理，不主动问是否下发/)
  assert.match(instructions, /普通变更按该 Skill 预览后只确认一次/)
  assert.match(skill, /已有 taskId 时只续办同一任务，不重建/)
  assert.match(skill, /只放\*\*一个单选问题\*\*/)
  assert.match(skill, /不设置理由题，不要求用户输入文字/)
  assert.match(skill, /同一问题明确单选「接受上述风险并提交审批」且没有 `custom` 文本时，才传 `riskAck: \{fingerprint, reason\}`/)
  assert.match(skill, /系统记录：用户已确认接受本次展示的预检风险并同意提交审批。/)
  assert.doesNotMatch(skill, /中放两个问题|第二项返回用户填写/)
  assert.match(skill, /风险分支一并传真实 `riskAck`，无风险不传/)
  assert.match(skill, /items\[\]\.status=blocked 不等于风险待确认/)
  assert.match(skill, /设备生效须有执行与回读证据/)
  assert.ok(instructions.includes('hostIds=[String(sourceSoftwareId)]'))
})
