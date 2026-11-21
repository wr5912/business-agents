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

function example() {
  const blocks = [...reference.matchAll(/```json\n([\s\S]*?)\n```/g)]
  assert.equal(blocks.length, 1)
  return JSON.parse(blocks[0][1])
}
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
  const input = example()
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

test('保留停止位置、原任务恢复、风险和设备生效证据边界', () => {
  for (const stop of ['preview', 'draft', 'apply']) assert.ok(skill.includes(`stop=${stop}`))
  assert.match(skill, /已有 taskId 时按组合恢复合同续办同一任务/)
  assert.match(skill, /items\[\]\.status=blocked 不等于风险待确认/)
  assert.match(skill, /设备生效须有执行与回读证据/)
  assert.ok(instructions.includes('hostIds=[String(sourceSoftwareId)]'))
})
