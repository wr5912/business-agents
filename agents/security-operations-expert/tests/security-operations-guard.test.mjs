import assert from 'node:assert/strict'
import test from 'node:test'
import { apply, createSecurityOperationsGuard, visibleToolsForDepth } from '../dsh/managed/security-operations-guard.mjs'
import { selectTroubleshootingRun } from '../dsh/managed/security-report-source.mjs'

test('主会话的 Skill 切换不阻断已注册 MCP、定时任务及用户后续问题', () => {
  const registered = new Set(['mcp__inspection__list_executable_inspections', 'mcp__new-service__query'])
  const guard = createSecurityOperationsGuard({ registeredMcp: exec => registered.has(exec.name) })
  const agent = { session: { header: { delegationDepth: 0 } } }
  const decide = (name, args = {}) => guard.decide({ agent, name, arguments: args })
  guard.beginTurn(agent, '巡检后统计事件')
  assert.equal(decide('skill', { name: 'security-inspection' }), undefined)
  assert.equal(decide('mcp__inspection__list_executable_inspections'), undefined)
  assert.equal(decide('skill', { name: 'policy-configuration' }), undefined)
  assert.equal(decide('mcp__new-service__query'), undefined)
  for (const name of ['schedule_create', 'schedule_list', 'schedule_view', 'schedule_edit']) {
    assert.equal(decide(name), undefined, name)
    assert.ok(visibleToolsForDepth(0).includes(name), name)
    assert.ok(!visibleToolsForDepth(1).includes(name), name)
  }
  for (const action of ['update', 'delete']) assert.equal(decide('schedule_edit', { id: 'schedule-task', action }), undefined)
  assert.ok(decide('schedule_update'))
  assert.ok(decide('schedule_delete'))
  assert.equal(decide('analyze_pending_threat_incidents'), undefined)
  assert.ok(decide('mcp__unknown__write'))
})

test('注册目录不能越过永久禁用与专用子角色边界', () => {
  const guard = createSecurityOperationsGuard({ registeredMcp: () => true })
  const root = { session: { header: { delegationDepth: 0 } } }
  const child = { session: { header: { delegationDepth: 1 } } }
  assert.match(guard.decide({ agent: root, name: 'mcp__policy-configuration__confirm_policy_configuration' }), /永久禁用/)
  assert.match(guard.decide({ agent: root, name: 'analyze_threat_incident' }), /专用子 Agent/)
  assert.equal(guard.decide({ agent: child, name: 'analyze_threat_incident' }), undefined)
  for (const name of ['schedule_create', 'schedule_list', 'schedule_view', 'schedule_edit']) {
    assert.match(guard.decide({ agent: child, name }), /主 Agent/)
  }
  assert.match(guard.decide({ agent: child, name: 'mcp__new-service__write' }), /当前子角色/)
  assert.ok(visibleToolsForDepth(0).includes('schedule_create'))
  assert.ok(!visibleToolsForDepth(1).includes('schedule_create'))
})

test('同一用户请求只启动一个排故 Run，重复调用不覆盖原报告来源', async () => {
  const startTool = 'mcp__troubleshooting-compositions__diagnose_business_access'
  const getter = 'mcp__troubleshooting-compositions__get_composition_run'
  const group = 'troubleshooting-compositions'
  const observers = new Map()
  apply({
    tools: { guard() {} },
    mcpSessionManager: { resolveTool: (_source, raw) => `mcp__${group}__${raw}` },
    on: (name, handler) => observers.set(name, handler),
  })
  const execute = observers.get('tools/execute') ?? ((_exec, next) => next())
  const events = [], agent = { id: 'session-fixture', session: { snapshotEvents: () => events } }
  const add = (type, data) => events.push({ seq: events.length + 1, type, data })
  add('turn/start', { turn: 1 })
  add('user/message', { id: 'request-1', role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: '核查文档示例连接' }] })
  add('tool/call', { name: startTool, callId: 'first', arguments: '{}', turn: 1, step: 1 })
  let starts = 0
  const start = async () => ({ isError: false, content: [{ type: 'text', text: JSON.stringify({
    run_id: `run-fixture-${++starts}`, composition_id: 'troubleshooting-business-access', status: 'accepted',
  }) }] })
  let finishFirst
  const pending = new Promise(resolve => { finishFirst = resolve })
  const first = execute({ agent, name: startTool, callId: 'first' }, async () => { await pending; return start() })
  add('tool/call', { name: startTool, callId: 'second', arguments: '{}', turn: 1, step: 1 })
  const second = await execute({ agent, name: startTool, callId: 'second' }, start)
  finishFirst()
  const original = await first
  for (const [callId, result] of [['second', second], ['first', original]]) {
    add('tool/result', { turn: 1, step: 1, meta: result.meta, message: {
      role: 'tool', toolCallId: callId, source: { kind: 'tool', callId }, content: result.content, isError: result.isError,
    } })
  }
  assert.equal(second.isError, true)
  assert.equal(starts, 1)
  assert.equal(selectTroubleshootingRun(agent.id, events).run_id, 'run-fixture-1')
  let queried = false
  await execute({ agent, name: getter, callId: 'read' }, async () => { queried = true })
  assert.equal(queried, true)
  add('turn/end', { turn: 1 })
  add('turn/start', { turn: 2 })
  add('user/message', { id: 'request-2', role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: '重新排查文档示例连接' }] })
  assert.equal((await execute({ agent, name: startTool, callId: 'third' }, start)).isError, false)
  assert.equal(starts, 2)
})
