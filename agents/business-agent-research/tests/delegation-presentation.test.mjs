import assert from 'node:assert/strict'
import test from 'node:test'
import { delegationReceipt } from '../dsh-home/profiles/web/harness-bundle/plugins/security-operations-ui/delegation.js'
import { apply } from '../dsh-home/profiles/web/harness-bundle/plugins/research-scope.mjs'

const content = [{ type: 'text', text: 'started subagent test-child-session' }]
const args = JSON.stringify({ description: '研判威胁事件 INC-20261026-000022' })
test('启动回执提供中文角色与任务，聊天正文不暴露内部会话编号', () => {
  for (const [tool, role] of [
    ['delegate_threat_analysis', '威胁研判子智能体'],
    ['delegate_fault_analysis', '故障分析子智能体'],
    ['delegate_response_planning', '响应规划子智能体'],
  ]) {
    const receipt = delegationReceipt(tool, content, args)
    assert.equal(receipt.title, tool === 'delegate_threat_analysis' ? '威胁研判任务已开始' : `已启动${role}`)
    assert.equal(receipt.subagentId, 'test-child-session')
    assert.match(receipt.markdown, /INC-20261026-000022/)
    assert.match(receipt.markdown, /结果将在任务结束后返回/)
    assert.doesNotMatch(receipt.markdown, /test-child-session|started subagent|已完成/)
  }
})

test('缺少参数不丢启动状态，其他结果和失败不会误报启动', () => {
  assert.equal(delegationReceipt('delegate_threat_analysis', content, '{')?.task, undefined)
  assert.equal(delegationReceipt('another_tool', content, args), undefined)
  assert.equal(delegationReceipt('delegate_threat_analysis', [{ type: 'text', text: 'execution failed' }], args), undefined)
})

test('威胁研判子角色成功加载本轮技能后才可读取指定合同', () => {
  const events = [{ type: 'turn/start', seq: 1 }]
  const agent = { session: { header: { delegationDepth: 1, agentPreset: 'research-threat-analysis' }, snapshotEvents: () => events } }
  const file_path = '/var/lib/dsh/skills/threat-analysis/references/tool-contract.md'
  let guard
  apply({ tools: { guard(fn) { guard = fn } }, mcpSessionManager: { resolveTool() {} }, on() {} }, { role: 'threat-analysis' })
  const read = (args = { file_path }) => guard({ agent, name: 'read', arguments: args })
  assert.match(read(), /先成功加载/u)
  const message = { toolCallId: 'skill-1', source: { kind: 'tool', callId: 'skill-1' }, content: [] }
  events.push({ type: 'tool/call', seq: 2, data: { name: 'skill', callId: 'skill-1' } },
    { type: 'tool/result', seq: 3, data: { message } })
  assert.match(read(), /先成功加载/u)
  message.content.push({ type: 'text', text: '技能正文' })
  assert.equal(read(), undefined)
  assert.match(read({ path: file_path }), /只允许读取/u)
  assert.match(read({ file_path: '/work/harness/workspace/example.md' }), /只允许读取/u)
  events.push({ type: 'turn/start', seq: 4 })
  assert.match(read(), /先成功加载/u)
})
