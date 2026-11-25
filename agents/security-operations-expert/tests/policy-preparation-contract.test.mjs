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

test('普通变更只有一次下发确认，取消不写入；保留原任务和证据边界', () => {
  for (const stop of ['preview', 'draft', 'apply']) assert.ok(skill.includes(`stop=${stop}`))
  assert.match(skill, /不让用户在预览、草稿、执行之间选择/)
  assert.match(skill, /先以 `stop=preview` 做真实预览，不保存任务/)
  assert.match(skill, /只问一次“是否执行下发？”，两个选项为“执行下发”和“取消”/)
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
